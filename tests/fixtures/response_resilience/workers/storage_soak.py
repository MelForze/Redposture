"""Finite standalone child workload for disposable neutral metadata stores."""

from __future__ import annotations

import gc
import json
import os
import resource
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[4]))

from redposture_core.discovery_spool import SpoolingRecords  # noqa: E402
from redposture_core.json_stream import JSONScalarStream  # noqa: E402


def fd_count():
    directory = Path("/proc/self/fd") if Path("/proc/self/fd").is_dir() else Path("/dev/fd")
    if not directory.is_dir():
        raise RuntimeError("file descriptor telemetry unavailable")
    return len(os.listdir(directory))


def high_water_bytes():
    value = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return int(value if sys.platform == "darwin" else value * 1024)


def cycle(number, *, malformed):
    initial_fd = fd_count()
    records = SpoolingRecords()
    directory = Path(records._temporary.name)
    pending = {}
    expected = [{"ordinal": number * 4 + offset} for offset in range(4)]
    peak_fd = fd_count()

    def primitive(item):
        path, value = item
        assert len(path) == 2 and path[1] == "ordinal"
        pending[path[0]] = {"ordinal": value}

    def end(path, kind):
        if kind == "object":
            records.append(pending.pop(path[0]))

    parser = JSONScalarStream(lambda *_args: None, on_primitive=primitive, on_container_end=end)
    try:
        payload = json.dumps(expected, separators=(",", ":")).encode("ascii")
        if malformed:
            payload = payload[:-1] + b',{"ordinal":'
        # Five-byte slices cross field names, numbers and container boundaries.
        for offset in range(0, len(payload), 5):
            parser.feed(payload[offset : offset + 5])
            peak_fd = max(peak_fd, fd_count())
        if malformed:
            try:
                parser.finish()
            except ValueError as error:
                assert "incomplete JSON" in str(error)
            else:
                raise AssertionError("truncated metadata document was accepted")
            assert parser.root_state == "failed" and parser.stack == []
        else:
            parser.finish()
        assert len(records) == 4
        assert list(records) == expected
        assert records._db is None
        peak_fd = max(peak_fd, fd_count())
    finally:
        parser.close()
        try:
            records.finish()
        finally:
            records._temporary.cleanup()
    assert records._db is None
    assert not directory.exists()
    assert fd_count() <= initial_fd
    return peak_fd, len(records)


def main():
    started = time.monotonic()
    for number in range(16):
        cycle(number, malformed=number % 8 == 0)
    gc.collect()
    baseline = {"fd_count": fd_count(), "rss_high_water_bytes": high_water_bytes()}
    peak_fd = baseline["fd_count"]
    peak_rss = baseline["rss_high_water_bytes"]
    failures = 0
    verified_records = 0
    removed_directories = 0
    for number in range(256):
        malformed = number % 8 == 0
        cycle_peak_fd, verified = cycle(number + 16, malformed=malformed)
        peak_fd = max(peak_fd, cycle_peak_fd)
        verified_records += verified
        removed_directories += 1
        failures += int(malformed)
        peak_rss = max(peak_rss, high_water_bytes())
    gc.collect()
    final = {"fd_count": fd_count(), "rss_high_water_bytes": high_water_bytes()}
    evidence = {
        "schema_version": 1,
        "pid": os.getpid(),
        "warmup_stores": 16,
        "measured_stores": 256,
        "records_per_store": 4,
        "verified_records": verified_records,
        "failed_parse_controls": failures,
        "healthy_measured_stores": 256 - failures,
        "removed_measured_directories": removed_directories,
        "baseline": baseline,
        "peak": {"fd_count": peak_fd, "rss_high_water_bytes": peak_rss},
        "final": final,
        "rss_metric": "ru_maxrss process lifetime high-water bytes; not current RSS",
        "fd_metric": "sampled directory entry count for own child descriptors; includes telemetry enumeration effects",
        "elapsed_seconds": time.monotonic() - started,
    }
    print(json.dumps(evidence, sort_keys=True))


if __name__ == "__main__":
    main()
