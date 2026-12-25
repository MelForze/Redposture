"""Advanced-only isolated repeated inert runtime resource workload."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 for owned-child runtime soak", allow_module_level=True)

from scripts.qa_memory_workload import run_memory_workload  # noqa: E402


@pytest.mark.skipif(
    sys.platform != "darwin" and not sys.platform.startswith("linux"), reason="POSIX own FD/RSS counters"
)
def test_fresh_commands_do_not_accumulate_owned_runtime_resources(tmp_path: Path) -> None:
    worker = Path(__file__).parent / "fixtures" / "response_resilience" / "workers" / "runtime_soak.py"
    proof = run_memory_workload(worker, "work", 1000, timeout=45)
    (tmp_path / "runtime-resource-evidence.json").write_text(json.dumps(proof, indent=2), encoding="utf-8")
    assert proof["count"] == 1000
    assert proof["commands"] == 25
    assert proof["records_per_command"] == 40
    assert proof["warmup_records"] == 120
    assert proof["baseline_fd"] == proof["final_fd"]
    assert proof["final_peak_bytes"] - proof["baseline_peak_bytes"] <= proof["peak_growth_limit_bytes"]
    assert len(proof["samples"]) == 5
    assert proof["owned_tmp_empty"] is True
    assert proof["totals"] == {
        "states_opened": 1120,
        "states_closed": 1120,
        "progress_closed": 28,
        "sinks_closed": 28,
    }
