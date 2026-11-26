"""Prepared fresh-process metadata stress, not a native Oracle-valid SQL claim.

Usage: python oracle_stored_source_large_child.py OUT VALUE_BYTES OBJECTS FORMAT
VALUE_BYTES is decimal 10000000/100000000, divided across 1/100/10000 objects.
Only TNS/native responses are controlled; host_stage/run_plan/output are real.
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
from types import SimpleNamespace
from unittest.mock import patch

ROOT = next(p for p in Path(__file__).resolve().parents if (p / "redposture.py").is_file())
sys.path.insert(0, str(ROOT))
from redposture_core.cli_args import parse_args  # noqa: E402
from redposture_core.console import Console  # noqa: E402
from redposture_core.discovery_values import DiskBackedText  # noqa: E402
from redposture_core.json_stream import JSONScalarStream  # noqa: E402
from redposture_core.modules.oracle import actions, stage  # noqa: E402
from redposture_core.stage_runtime import AuditCommandRunner, build_basic_credential_runs  # noqa: E402

OUT, VALUE_BYTES, OBJECTS, FMT = Path(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
assert VALUE_BYTES in {10_000_000, 100_000_000} and OBJECTS in {1, 100, 10000} and FMT in {"txt", "json"}
OUT.mkdir(parents=True, exist_ok=True)
OWNED_TMP = OUT / "owned-tmp"
OWNED_TMP.mkdir(exist_ok=True)
tempfile.tempdir = str(OWNED_TMP)
FILL = "aB7!" * 16384
TAIL = ":end42"
CLIENTS = []


def size(index):
    return VALUE_BYTES // OBJECTS + (VALUE_BYTES % OBJECTS if index == OBJECTS - 1 else 0)


def value_chunks(index):
    head = f"owned-{index:05d}:"
    yield head
    remaining = size(index) - len(head) - len(TAIL)
    while remaining:
        piece = FILL[: min(remaining, len(FILL))]
        yield piece
        remaining -= len(piece)
    yield TAIL


def expected_sha(index):
    digest = hashlib.sha256()
    for text in value_chunks(index):
        digest.update(text.encode())
    return digest.hexdigest()


def source_rows(index):
    head = f"PROCEDURE MAIN_{index:05d} AS BEGIN configure(password => '"
    tail = "'); END;"
    total = len(head) + size(index) + len(tail)
    count = (total + 3999) // 4000
    pending = head
    number = 0
    for part in value_chunks(index):
        pending += part
        while len(pending) >= 4000:
            number += 1
            yield {
                "owner": "SYSTEM",
                "name": f"MAIN_{index:05d}",
                "type": "PROCEDURE",
                "line": number,
                "text": pending[:4000],
                "source_last_line": count,
                "source_line_count": count,
            }
            pending = pending[4000:]
    pending += tail
    while pending:
        number += 1
        yield {
            "owner": "SYSTEM",
            "name": f"MAIN_{index:05d}",
            "type": "PROCEDURE",
            "line": number,
            "text": pending[:4000],
            "source_last_line": count,
            "source_line_count": count,
        }
        pending = pending[4000:]
    assert number == count


class Client:
    def __init__(self, **options):
        assert options["username"] == "system" and options["password"] == "oracle" and options["service"] == "FREEPDB1"
        self.connection = SimpleNamespace(call_timeout=5000)
        self.closes = 0
        self.selects = []
        CLIENTS.append(self)

    def close(self):
        self.closes += 1

    def current_context(self):
        return {"session_user": "SYSTEM", "con_name": "FREEPDB1", "cdb_name": "FREE"}

    def server_banner(self):
        return {"version": "23.26.3.0.0", "banner": "Oracle AI Database 26ai Free Release 23.26.3.0.0"}

    def iter_tables(self, _schema):
        return iter(())

    def iter_query_rows(self, sql, params=None, **kwargs):
        assert sql.startswith("select ") and params == {"owner": "SYSTEM"} and kwargs["deadline"] is not None
        view = next(
            view
            for view in ("SYS.ALL_SOURCE", "SYS.ALL_SCHEDULER_JOBS", "SYS.ALL_SCHEDULER_JOB_ARGS", "SYS.USER_JOBS")
            if view in sql
        )
        self.selects.append(view)
        if view == "SYS.ALL_SOURCE":
            for index in range(OBJECTS):
                yield from source_rows(index)


def opened(_host, _port, **options):
    return Client(**options)


def targets(*_args, **options):
    return [
        {
            "protocol": options["protocol_candidates"][0],
            "service": "FREEPDB1",
            "sid": None,
            "status": "available",
            "exists": True,
            "auth_required": True,
            "error": "authentication required",
        }
    ]


def fds():
    for directory in (Path("/dev/fd"), Path("/proc/self/fd")):
        if directory.is_dir():
            return len(list(directory.iterdir()))
    return None


baseline_fds = fds()
baseline_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
args = parse_args(
    [
        "oracle",
        "-t",
        "qa.invalid:1521",
        "-u",
        "system",
        "-p",
        "oracle",
        "--service",
        "FREEPDB1",
        "--protocol",
        "tcp",
        "--discover",
        "--schema",
        "SYSTEM",
        "--discover-time",
        "600",
        "--workers",
        "1",
        "--timeout",
        "5",
        "--no-color",
        "-f",
        FMT,
        "-o",
        str(OUT / ("saved." + FMT)),
    ]
)
assert stage.policy.validate_args(args, Console(no_color=True)) is None
args._audit_credential_runs = build_basic_credential_runs(args)
spec = replace(stage.build_oracle_spec(args), detect_async=None)
runner = AuditCommandRunner(
    args=args, spec=spec, logger=object(), console=Console(no_color=True, structured_output=FMT == "json")
)
with (
    patch.object(actions, "_open_client", opened),
    patch.object(actions, "_probe_listener_targets", targets),
    patch.object(
        actions, "tns_listener_command", return_value={"ok": True, "text": "(DESCRIPTION=(ERR=1189))", "error": None}
    ),
):
    result = runner.run_plan(stage.build_oracle_plan(args))
record = result.records[0]
report = record["content_discovery"]
assert len(report["findings"]) == OBJECTS
for finding in report["findings"]:
    location = finding["locations"][0]
    index = int(location["object_name"].removeprefix("MAIN_"))
    digest = hashlib.sha256()
    for text in (
        finding["value"].iter_text_chunks() if isinstance(finding["value"], DiskBackedText) else (finding["value"],)
    ):
        digest.update(text.encode())
    assert digest.hexdigest() == expected_sha(index)
    assert location["column"] == "TEXT" and location["database"] == "FREEPDB1" and location["owner"] == "SYSTEM"
    assert "SYS.ALL_SOURCE" in finding["object_path"] and location["object_name"] in finding["object_path"]
source = next(row for row in report["sources"] if row["id"] == "oracle.stored_program_sources")
assert source["read"] == OBJECTS and source["complete"] is True
assert len(CLIENTS) == 1 and CLIENTS[0].closes == 1 and len(CLIENTS[0].selects) == 4

saved = OUT / ("saved." + FMT)
saved_sha = hashlib.sha256()
saved_bytes = saved_matches = places = 0
candidate = None
candidate_prefix = ""
pending = b""
place_pending = ""
txt_place_count = 0
txt_place_tail = b""


def json_string(path, text, final):
    global candidate, candidate_prefix, saved_matches, places, place_pending
    if len(path) != 4 or path[:2] != ("content_discovery", "findings"):
        return
    if path[-1] == "value":
        if candidate is None:
            candidate = hashlib.sha256()
            candidate_prefix = ""
        candidate_prefix = (candidate_prefix + text)[:32]
        candidate.update(text.encode())
        if final:
            index = int(candidate_prefix.split(":", 1)[0].removeprefix("owned-"))
            assert candidate.hexdigest() == expected_sha(index)
            saved_matches += 1
            candidate = None
    elif path[-1] == "object_path":
        place_pending += text
        assert len(place_pending) < 1024
        if final:
            assert "SYS.ALL_SOURCE" in place_pending and "MAIN_" in place_pending
            places += 1
            place_pending = ""


parser = JSONScalarStream(json_string) if FMT == "json" else None
try:
    with saved.open("rb") as handle:
        while chunk := handle.read(65536):
            assert b"\x1b" not in chunk
            saved_sha.update(chunk)
            saved_bytes += len(chunk)
            if parser is not None:
                parser.feed(chunk)
                continue
            txt_place_count += (txt_place_tail + chunk).count(b"SYS.ALL_SOURCE")
            txt_place_tail = chunk[-len(b"SYS.ALL_SOURCE") + 1 :]
            pending += chunk
            while pending:
                marker = b'Value="' if candidate is None else b'" Place='
                position = pending.find(marker)
                if position < 0:
                    keep = len(marker) - 1
                    if candidate is not None and len(pending) > keep:
                        part = pending[:-keep]
                        candidate_prefix = (candidate_prefix + part.decode())[:32]
                        candidate.update(part)
                    pending = pending[-keep:]
                    break
                if candidate is None:
                    candidate = hashlib.sha256()
                    candidate_prefix = ""
                else:
                    candidate_prefix = (candidate_prefix + pending[:position].decode())[:32]
                    candidate.update(pending[:position])
                    index = int(candidate_prefix.split(":", 1)[0].removeprefix("owned-"))
                    assert candidate.hexdigest() == expected_sha(index)
                    saved_matches += 1
                    candidate = None
                    places += 1
                pending = pending[position + len(marker) :]
    if parser is not None:
        parser.finish()
finally:
    if parser is not None:
        parser.close()
assert saved_matches == places == OBJECTS
if FMT == "txt":
    assert txt_place_count == OBJECTS
metrics = {
    "value_bytes_decimal": VALUE_BYTES,
    "objects": OBJECTS,
    "format": FMT,
    "first_value_sha256": expected_sha(0),
    "last_value_sha256": expected_sha(OBJECTS - 1),
    "saved_full_value_sha_matches": saved_matches,
    "saved_places": places,
    "saved_sha256": saved_sha.hexdigest(),
    "saved_bytes": saved_bytes,
    "sources": report["sources"],
    "rss_before_raw": baseline_rss,
    "rss_peak_raw": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
    "rss_unit": "bytes" if sys.platform == "darwin" else "KiB",
    "fds_before": baseline_fds,
    "native_oracle_schema_or_literal_limit_claim": False,
}
del finding, location, record, report, result, runner, spec, parser
gc.collect()
metrics["fds_after"] = fds()
metrics["owned_tmp_after"] = sorted(str(p.relative_to(OWNED_TMP)) for p in OWNED_TMP.rglob("*") if p.is_file())
(OUT / "metrics.json").write_text(json.dumps(metrics, indent=2) + "\n")
print(json.dumps(metrics))
