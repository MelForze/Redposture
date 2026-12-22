"""The new HTML-only identity keeps Airflow colors and honest auth unknown."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests.test_https_service_transport_matrix import _https_reference
from tests.test_new_module_color_parity import airflow, characters, colors
from tests.test_scan_accuracy import ROOT
from tests.test_scan_http_proxy import _command


@pytest.mark.parametrize("mode", ["direct", "proxychains4"])
def test_html_only_nexus_cli_color_plain_and_saved_reports(
    tmp_path: Path, mtls_material: dict[str, Path], mode: str
) -> None:
    page = (ROOT / "tests/fixtures/detection_pages/nexus-3.72.0.html").read_bytes()
    environment = {**os.environ, "FORCE_COLOR": "1"}
    environment.pop("NO_COLOR", None)
    with (
        _https_reference("nexus", mtls_material, page_only=page) as (port, requests, _names),
        _command(tmp_path, mode) as (host, prefix, extra, _proxy),
    ):
        command = prefix + [
            sys.executable,
            "redposture.py",
            "nexus",
            "-t",
            f"https://{host}:{port}/",
            "--retries",
            "0",
            "--timeout",
            "2",
            *extra,
        ]

        def run(*options: str) -> str:
            result = subprocess.run(
                command + list(options), cwd=ROOT, env=environment, capture_output=True, text=True, timeout=30
            )
            assert result.returncode == 0, result.stderr
            assert "Traceback" not in result.stdout + result.stderr
            return result.stdout

        saved = tmp_path / "colored.txt"
        colored = run("-o", str(saved))
        assert "\x1b[" in colored
        heading = next(line for line in colored.splitlines() if "Nexus Repository" in line)
        reference = airflow("[*] Airflow (auth required:unknown) (version:3.72.0)")
        assert colors(heading, "NEXUS") == colors(reference, "AIRFLOW")
        for field in ["[*]", "auth required:unknown", "version:3.72.0"]:
            assert colors(heading, field) == colors(reference, field)
        plain = run("--no-color", "-o", str(tmp_path / "plain.txt"))
        assert "\x1b" not in plain
        # Terminal padding and saved TAB separators differ, semantic text does not.
        assert characters(colored)[0].split() == plain.split()
        for path in [saved, tmp_path / "plain.txt"]:
            text = path.read_text()
            assert "\x1b" not in text and "(auth required:unknown)" in text
            assert sum("Nexus Repository" in line for line in text.splitlines()) == 1
        document = tmp_path / "record.json"
        payload = run("--no-color", "-f", "json", "-o", str(document))
        assert "\x1b" not in payload + document.read_text()
        row = next(json.loads(line) for line in payload.splitlines() if line.startswith("{"))
        assert row["is_nexus"] is True and row["auth_required"] is None
        assert row["nexus_info"]["detected_by"] == "application_markup"
    assert requests and not any(auth for _, _, auth in requests)
    assert all(method == "GET" for method, _, _ in requests)
