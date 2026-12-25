"""Advanced-only isolated long-series HTTP correctness and resource evidence."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 for owned HTTP resource series", allow_module_level=True)

_WORKER = Path(__file__).parent / "fixtures" / "response_resilience" / "workers" / "http_soak.py"


def test_isolated_http_metadata_long_series_keeps_fds_rss_and_connections_bounded(tmp_path: Path) -> None:
    operations = int(os.environ.get("REDPOSTURE_HTTP_SOAK_OPERATIONS", "1024"))
    assert 1024 <= operations <= 16_384
    environment = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    environment.pop("PYTHONOPTIMIZE", None)
    with tempfile.TemporaryDirectory(prefix="redposture-http-soak-") as temporary:
        directory = Path(temporary)
        result = subprocess.run(
            [sys.executable, str(_WORKER.resolve()), str(operations)],
            cwd=directory,
            env=environment,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30 + 2 * operations // 256,
            check=False,
        )
        # Preserve diagnostics even when an unchanged resource assertion is RED.
        evidence = tmp_path / "HTTPresource-evidence.json"
        try:
            report = json.loads(result.stdout)
        except ValueError:
            evidence.write_text(json.dumps({"stdout": result.stdout, "stderr": result.stderr}, indent=2))
            pytest.fail(f"HTTP child did not emit JSON evidence: {evidence}\n{result.stdout}{result.stderr}")
        evidence.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        assert result.returncode == 0, f"resource evidence: {evidence}\n{result.stdout}{result.stderr}"
        assert result.stderr == ""
        assert report["operations_per_lifecycle"] == operations
        assert report["lifecycle_count"] == 2
        assert report["total_completed"] == 2 * (operations + 32)
        assert len(report["lifecycles"]) == 2
        for lifecycle in report["lifecycles"]:
            assert lifecycle["operations"] == operations
            assert lifecycle["warmup"] == 32
            assert lifecycle["completed"] == operations + 32
            assert lifecycle["stats"] == {
                "connections": 1,
                "reused": operations + 31,
                "requests": operations + 32,
                "retries": 0,
            }
            assert lifecycle["handlers_started"] == lifecycle["handlers_finished"] == 1
            assert lifecycle["socket_closed"] and lifecycle["owned_pool_empty"]
            assert lifecycle["final"]["fd"] <= lifecycle["initial"]["fd"]
            assert lifecycle["sampled_peak"]["rss"] - lifecycle["warm"]["rss"] <= 24 * 1024 * 1024
            assert lifecycle["final"]["rss"] - lifecycle["warm"]["rss"] <= 16 * 1024 * 1024
            assert lifecycle["temporary_entries"] == []
        _first, second = report["lifecycles"]
        assert second["final"]["fd"] <= report["resolver_probe"]["after"]["fd"]
        assert second["final"]["fd_identities"] == report["resolver_probe"]["after"]["fd_identities"]
        assert list(directory.iterdir()) == []
    assert not directory.exists()
