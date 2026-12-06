"""Ignore only generated lab metadata; retain semantic QA failures."""

from __future__ import annotations

import copy
from typing import Any

import pytest

from scripts.verify_postrun import _normalize_for_golden


def _kube(uid: str, revision: str) -> dict[str, Any]:
    return {
        "module": "kubeapi",
        "content_discovery": {
            "findings": [
                {
                    "value": "secret",
                    "locations": [
                        {
                            "uid": uid,
                            "resource_version": revision,
                            "namespace": "qa",
                            "object": "config",
                            "resource": "configmaps",
                            "object_path": "/data/password",
                        }
                    ],
                }
            ],
        },
    }


def test_kube_generated_location_metadata_preserves_location_and_content() -> None:
    first = _kube("a97757e6-43f5-4dff-b54e-123456789abc", "448")
    second = _kube("3b023c70-d17d-4ab2-9d53-abcdef123456", "437")
    assert _normalize_for_golden(first) == _normalize_for_golden(second)
    # Previous goldens already shortened UUID tails via Docker-ID normalization.
    first["content_discovery"]["findings"][0]["locations"][0]["uid"] = "a97757e6-43f5-4dff-b54e-<DOCKER_HEX>"
    assert _normalize_for_golden(first) == _normalize_for_golden(second)
    for key in ("namespace", "object", "resource", "object_path"):
        changed = copy.deepcopy(second)
        changed["content_discovery"]["findings"][0]["locations"][0][key] = "different"
        assert _normalize_for_golden(first) != _normalize_for_golden(changed)


@pytest.mark.parametrize(
    "field,value", [("uid", None), ("uid", "invalid"), ("resource_version", None), ("resource_version", 437)]
)
def test_kube_missing_or_invalid_metadata_remains_visible(field: str, value: Any) -> None:
    first = _kube("a97757e6-43f5-4dff-b54e-123456789abc", "448")
    changed = copy.deepcopy(first)
    changed["content_discovery"]["findings"][0]["locations"][0][field] = value
    assert _normalize_for_golden(first) != _normalize_for_golden(changed)
    del changed["content_discovery"]["findings"][0]["locations"][0][field]
    assert _normalize_for_golden(first) != _normalize_for_golden(changed)


def test_kube_metadata_inside_user_value_is_not_normalized() -> None:
    first = _kube("a97757e6-43f5-4dff-b54e-123456789abc", "448")
    first["content_discovery"]["findings"][0]["value"] = {"locations": [{"resource_version": "448"}]}
    second = copy.deepcopy(first)
    second["content_discovery"]["findings"][0]["value"]["locations"][0]["resource_version"] = "437"
    assert _normalize_for_golden(first) != _normalize_for_golden(second)


def _elastic(day: str) -> dict[str, Any]:
    scope = {"indices": ["user-index", "security-auditlog-" + day]}
    return {
        "module": "elastic",
        "credential_documents_scope": scope,
        "attempted_credentials": [{"credential_documents_scope": copy.deepcopy(scope)}],
    }


@pytest.mark.parametrize("label", ["opensearch_auth", "opensearch_observer"])
def test_daily_opensearch_audit_index_preserves_count_and_scope(label: str) -> None:
    first, second = _elastic("2026.11.27"), _elastic("2026.11.28")
    assert _normalize_for_golden(first, label=label) == _normalize_for_golden(second, label=label)
    for delta in (-1, 1):
        changed = copy.deepcopy(second)
        if delta < 0:
            changed["credential_documents_scope"]["indices"].pop()
        else:
            changed["credential_documents_scope"]["indices"].append("security-auditlog-2026.11.29")
        assert _normalize_for_golden(first, label=label) != _normalize_for_golden(changed, label=label)
    changed = copy.deepcopy(second)
    changed["attempted_credentials"][0]["credential_documents_scope"]["indices"][0] = "other-user-index"
    assert _normalize_for_golden(first, label=label) != _normalize_for_golden(changed, label=label)


def test_audit_dates_in_user_data_and_other_labels_remain_strict() -> None:
    first, second = _elastic("2026.11.27"), _elastic("2026.11.28")
    assert _normalize_for_golden(first, label="elastic_auth") != _normalize_for_golden(second, label="elastic_auth")
    first["content_discovery"] = {"findings": [{"value": first["credential_documents_scope"]}]}
    second = copy.deepcopy(first)
    second["content_discovery"]["findings"][0]["value"]["indices"][1] = "security-auditlog-2026.11.28"
    assert _normalize_for_golden(first, label="opensearch_auth") != _normalize_for_golden(
        second, label="opensearch_auth"
    )


def _clickhouse(count: int) -> dict[str, Any]:
    return {
        "module": "clickhouse",
        "discover_report": {
            "sources": [
                {
                    "id": "clickhouse.table_chunks",
                    "scope": "fresh_data_chunk_attempts_excluding_checkpoint_reuse",
                    "implemented": True,
                    "requested": count,
                    "read": count,
                    "denied": 0,
                    "unsupported": False,
                    "complete": True,
                }
            ],
            "status": "complete",
            "findings": [{"value": "secret"}],
        },
    }


def test_clickhouse_partition_count_preserves_successful_complete_traversal() -> None:
    assert _normalize_for_golden(_clickhouse(12), label="clickhouse_extended_defcreds") == _normalize_for_golden(
        _clickhouse(14), label="clickhouse_extended_defcreds"
    )


@pytest.mark.parametrize(
    "field,value",
    [
        ("read", 0),
        ("read", 11),
        ("read", 15),
        ("read", True),
        ("requested", -1),
        ("complete", False),
        ("denied", 1),
        ("unsupported", True),
        ("implemented", False),
        ("scope", "other"),
    ],
)
def test_clickhouse_chunk_failures_are_not_hidden(field: str, value: Any) -> None:
    first = _clickhouse(12)
    second = copy.deepcopy(first)
    second["discover_report"]["sources"][0][field] = value
    assert _normalize_for_golden(first, label="clickhouse_extended_defcreds") != _normalize_for_golden(
        second, label="clickhouse_extended_defcreds"
    )


def test_clickhouse_empty_missing_and_user_counts_remain_strict() -> None:
    first = _clickhouse(12)
    assert _normalize_for_golden(first, label="clickhouse_extended_defcreds") != _normalize_for_golden(
        _clickhouse(0), label="clickhouse_extended_defcreds"
    )
    second = copy.deepcopy(first)
    del second["discover_report"]["sources"][0]["read"]
    assert _normalize_for_golden(first, label="clickhouse_extended_defcreds") != _normalize_for_golden(
        second, label="clickhouse_extended_defcreds"
    )
    assert _normalize_for_golden(_clickhouse(12), label="other") != _normalize_for_golden(
        _clickhouse(14), label="other"
    )
    second = copy.deepcopy(first)
    second["discover_report"]["findings"][0]["value"] = "other-secret"
    assert _normalize_for_golden(first, label="clickhouse_extended_defcreds") != _normalize_for_golden(
        second, label="clickhouse_extended_defcreds"
    )
