"""Keep the real-service OpenSearch credential QA aligned with the scan contract."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from scripts.verify_postrun import _validate_opensearch_defcreds_contract


def _native_defcreds_record() -> dict[str, Any]:
    pairs = (
        ("admin", "admin"),
        ("admin", "changeme"),
        ("admin", "password"),
        ("admin", "12345678"),
        ("elastic", "changeme"),
        ("elastic", "elastic"),
        ("elastic", "password"),
        ("elastic", "12345678"),
        ("kibana", "changeme"),
        ("kibana", "kibana"),
        ("logstash", "logstash"),
        ("logstash_system", "changeme"),
        ("opensearch", "opensearch"),
        ("opensearch", "password"),
    )
    attempts = []
    for index, (username, password) in enumerate(sorted(pairs)):
        verified = index == 10
        attempts.append(
            {
                "username": username,
                "password": password,
                "source": "default",
                "status": "weak_default_creds" if verified else "auth_required",
                "error": None if verified else "authentication failed",
                "auth_probe_status": "verified" if verified else "rejected",
                "auth_probe_http_status": 200 if verified else 401,
                "auth_probe_endpoint": "/_plugins/_security/authinfo",
                "auth_error_detail": None if verified else {"status": 401},
                "network_attempted": True,
                "verification_capability": "identity_endpoint_supported",
            }
        )
    return {
        "host": "127.0.0.1",
        "port": 29201,
        "status": "weak_default_creds",
        "vendor": "opensearch",
        "scheme": "https",
        "auth_required": True,
        "auth_valid": True,
        "effective_username": "logstash",
        "error": None,
        "attempted_credentials": attempts,
    }


def test_opensearch_postrun_accepts_expanded_order_and_verified_logstash(tmp_path: Path) -> None:
    artifact = tmp_path / "opensearch.json"
    artifact.write_text(json.dumps(_native_defcreds_record()) + "\n", encoding="utf-8")
    _validate_opensearch_defcreds_contract(
        [{"label": "opensearch_defcreds", "exit_code": "0", "json_path": str(artifact)}]
    )


@pytest.mark.parametrize("mutation", ["redacted", "wrong-password", "swapped", "missing"])
def test_opensearch_postrun_rejects_missing_or_changed_input_pairs(tmp_path: Path, mutation: str) -> None:
    record = _native_defcreds_record()
    attempts = record["attempted_credentials"]
    if mutation == "redacted":
        for attempt in attempts:
            attempt["password"] = "<redacted>"
    elif mutation == "wrong-password":
        attempts[0]["password"] = "another-password"
    elif mutation == "swapped":
        attempts[0], attempts[1] = attempts[1], attempts[0]
    else:
        attempts.pop()
    artifact = tmp_path / "opensearch.json"
    artifact.write_text(json.dumps(record) + "\n", encoding="utf-8")
    with pytest.raises(SystemExit, match="input pair"):
        _validate_opensearch_defcreds_contract(
            [{"label": "opensearch_defcreds", "exit_code": "0", "json_path": str(artifact)}]
        )
