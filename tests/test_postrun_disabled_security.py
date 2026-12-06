"""Disabled security routes must not hide unrelated discovery failures."""

from __future__ import annotations

from typing import Any

import pytest

from scripts import verify_postrun as postrun


@pytest.mark.parametrize("label", ["elastic_open", "opensearch_open"])
@pytest.mark.parametrize(
    "fault",
    [None, "extra_denied", "extra_error", "missing", "status", "http_status", "reason", "read", "attempts", "complete"],
)
def test_disabled_security_requires_exact_surface_evidence(label: str, fault: str | None) -> None:
    contract = postrun._DISCOVER_LAB_CONTRACTS[label]
    expected = contract["unavailable_surfaces"]
    assert isinstance(expected, dict)
    surfaces: dict[str, Any] = {"index_inventory": {"status": "complete"}}
    for name, proof in expected.items():
        surfaces[name] = {
            "status": proof["status"],
            "objects_attempted": 1,
            "objects_scanned": 0,
            "error_detail": {"status": proof["http_status"], "reason": proof["reason"]},
        }
    coverage = {"status": "partial", "complete": False}
    row = surfaces["security_users"]
    if fault in {"extra_denied", "extra_error"}:
        surfaces["index_inventory"]["status"] = fault.removeprefix("extra_")
    elif fault == "missing":
        surfaces.pop("security_users")
    elif fault == "status":
        row["status"] = "denied"
    elif fault == "http_status":
        row["error_detail"]["status"] = 503
    elif fault == "reason":
        row["error_detail"]["reason"] = "proxy unavailable"
    elif fault == "read":
        row["objects_scanned"] = 1
    elif fault == "attempts":
        row["objects_attempted"] = 0
    elif fault == "complete":
        coverage["complete"] = True
    if fault is not None:
        with pytest.raises(SystemExit, match="coverage|surface"):
            postrun._validate_discover_surface_completion(label, coverage, surfaces, contract)
    else:
        postrun._validate_discover_surface_completion(label, coverage, surfaces, contract)


def test_secured_profile_still_requires_complete_coverage() -> None:
    with pytest.raises(SystemExit, match="did not complete"):
        postrun._validate_discover_surface_completion(
            "elastic_auth",
            {"status": "partial", "complete": False},
            {},
            postrun._DISCOVER_LAB_CONTRACTS["elastic_auth"],
        )
