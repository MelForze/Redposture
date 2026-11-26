"""Source accounting is observation history, never a server ACL or secret count."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.discovery_sources import SourceManifest
from redposture_core.storage_discovery import DiscoveryCollector


@pytest.mark.parametrize(
    "case,implemented,requested,read,denied,unsupported,complete",
    [
        ("not_requested", True, 0, 0, 0, False, False),
        ("unimplemented", False, 0, 0, 0, False, False),
        ("complete_empty", True, 1, 0, 0, False, True),
        ("complete_nonempty", True, 1, 2, 0, False, True),
        ("partial_prefix", True, 1, 2, 0, False, False),
        ("denied", True, 1, 0, 1, False, False),
        ("unsupported", True, 1, 0, 0, True, False),
    ],
)
def test_source_state_semantics_distinguishes_unread_empty_denied_and_unimplemented(
    case: str,
    implemented: bool,
    requested: int,
    read: int,
    denied: int,
    unsupported: bool,
    complete: bool,
) -> None:
    manifest = SourceManifest()
    manifest.declare("objects", implemented=implemented)
    if requested:
        manifest.request("objects", implemented=implemented, scope="selected_objects")
        if read:
            manifest.read("objects", read)
        manifest.finish("objects", complete=complete, denied=bool(denied), unsupported=unsupported)
    row = manifest.result()[0]
    assert {key: row[key] for key in ("implemented", "requested", "read", "denied", "unsupported", "complete")} == {
        "implemented": implemented,
        "requested": requested,
        "read": read,
        "denied": denied,
        "unsupported": unsupported,
        "complete": complete,
    }
    assert all(type(row[key]) is int for key in ("requested", "read", "denied"))
    assert all(type(row[key]) is bool for key in ("implemented", "unsupported", "complete"))
    assert "auth_required" not in row and "provided_credentials_ok" not in row
    if case == "complete_empty":
        assert row["requested"] == 1 and row["complete"] is True
    if case in {"not_requested", "unimplemented", "denied", "unsupported"}:
        # All share read=0, which alone says neither empty nor forbidden.
        assert row["read"] == 0 and row["complete"] is False


def test_source_merge_preserves_prior_reads_denials_and_independent_completed_scope() -> None:
    combined = SourceManifest()
    for name in ("changing", "finished"):
        combined.request(name, scope="first")
        combined.read(name, 2)
        combined.finish(name, complete=True)
    later = SourceManifest()
    later.request("changing", scope="second")
    later.finish("changing", complete=False, denied=True)
    combined.merge(later.result())
    rows: dict[str, Any] = {row["id"]: row for row in combined.result()}
    assert rows["changing"]["scope"] == "multiple_scopes"
    assert rows["changing"]["read"] == 2 and rows["changing"]["requested"] == 2
    assert rows["changing"]["denied"] == 1 and rows["changing"]["complete"] is False
    assert rows["finished"]["read"] == 2 and rows["finished"]["complete"] is True


@pytest.mark.parametrize("live", [True, False])
def test_shared_findings_delivery_and_occurrence_metadata_are_not_permission_proof(live: bool) -> None:
    emitted: list[str] = []
    ctx = SimpleNamespace(args=SimpleNamespace(discover_time=30), host="qa.invalid", port=80)
    if live:
        ctx.live_emit = emitted.extend
    collector = DiscoveryCollector("jenkins", ctx, {"status": "open_no_auth"})
    collector.add("object/first", {"password": "inactive-shared-source!42"})
    collector.add("object/first", {"password": "inactive-shared-source!42"})
    collector.add("object/second", {"password": "inactive-shared-source!42"})
    report = collector.result()
    assert len(report["findings"]) == 1 and report["findings"][0]["occurrence_count"] == 2
    assert report["live_emitted"] is live and bool(emitted) is live
    assert report["status"] == "complete"
    assert "provided_credentials_ok" not in report and "admin" not in report
