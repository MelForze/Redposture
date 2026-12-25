"""Advanced-only isolated resource series for neutral JSON record storage."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 for isolated storage resource series", allow_module_level=True)


def test_repeated_json_metadata_spools_release_descriptors_and_directories(tmp_path: Path):
    worker = Path(__file__).parent / "fixtures/response_resilience/workers/storage_soak.py"
    completed = subprocess.run(
        [sys.executable, "-I", str(worker)],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    evidence = json.loads(completed.stdout)
    (tmp_path / "storage-resource-evidence.json").write_text(json.dumps(evidence, indent=2), encoding="utf-8")
    assert evidence["schema_version"] == 1
    assert evidence["pid"] != os.getpid()
    assert evidence["warmup_stores"] == 16
    assert evidence["measured_stores"] == evidence["removed_measured_directories"] == 256
    assert evidence["verified_records"] == 1024
    assert evidence["records_per_store"] == 4
    assert evidence["failed_parse_controls"] == 32
    assert evidence["healthy_measured_stores"] == 224
    baseline, peak, final = evidence["baseline"], evidence["peak"], evidence["final"]
    assert final["fd_count"] <= baseline["fd_count"] + 1
    assert peak["fd_count"] <= baseline["fd_count"] + 4
    assert peak["rss_high_water_bytes"] >= baseline["rss_high_water_bytes"] > 0
    assert final["rss_high_water_bytes"] >= baseline["rss_high_water_bytes"]
    assert peak["rss_high_water_bytes"] - baseline["rss_high_water_bytes"] <= 32 * 1024 * 1024
    assert final["rss_high_water_bytes"] - baseline["rss_high_water_bytes"] <= 32 * 1024 * 1024
    assert "not current RSS" in evidence["rss_metric"]
