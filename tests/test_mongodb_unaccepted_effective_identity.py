"""A submitted but unaccepted pair is not the effective data identity."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from tests.test_mongodb_data_frontier_full_run import ROOT

CHILD = Path(__file__).parent / "fixtures" / "mongodb_ordinary_frontier_remainder_child.py"


@pytest.mark.parametrize(
    ("scenario", "username", "password", "verdict", "auth_required"),
    [
        ("rejected_anon", "wrong", "wrong", False, False),
        ("unverified_anon", "ghost", "maybe", None, False),
        ("rejected_protected", "wrong", "wrong", False, True),
        ("unverified_protected", "ghost", "maybe", None, True),
    ],
)
def test_actual_public_json_never_claims_an_unaccepted_effective_identity(
    tmp_path, scenario, username, password, verdict, auth_required
):
    result = subprocess.run(
        [sys.executable, str(CHILD), str(tmp_path), scenario, "normal", "json"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=8,
    )
    assert result.returncode in {0, 1}, result.stderr
    raw = (tmp_path / "saved.json").read_text()
    rows = [json.loads(line) for line in raw.splitlines() if line.strip()]
    root = next(row for row in rows if row.get("host") == "127.0.0.1" and row.get("is_mongodb") is True)
    assert root["auth_required"] is auth_required and root["provided_credentials_ok"] is verdict
    assert root["provided_username"] == username and root["provided_password"] == password
    attempts = root["credential_attempts"]
    assert len(attempts) == 1 and attempts[0]["username"] == username and attempts[0]["password"] == password
    assert attempts[0]["ok"] is verdict and not any(row["ok"] is True for row in attempts)
    # Keep operator-provided values/history, but do not call them an actor the
    # server actually authenticated or a credentialed client the module used.
    assert root.get("effective_username") is None
    assert "\x1b" not in raw + result.stdout + result.stderr
    final = json.loads((tmp_path / "final.json").read_text())
    assert all(count == 1 for count in final["closes"])
    assert final["active_ledgers"] == final["completed_ledgers"] == final["data_attachments"] == [0]
