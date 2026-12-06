"""Normalize generated QA metadata without hiding discovered credentials."""

from __future__ import annotations

import copy

from scripts import verify_postrun as postrun


def test_kube_auth_token_normalization_keeps_content_and_unknown_values():
    record = {
        "module": "kubeapi",
        "token": "first-qa-login-token",
        "attempted_credentials": [{"token": "second-qa-login-token"}, {"token": None}],
        "content_discovery": {"findings": [{"value": "found-token", "token": "user-field"}]},
        "data": {"token": "user-configuration-token"},
    }
    normalized = postrun._normalize_for_golden(record)
    assert normalized["token"] == "<QA_AUTH_TOKEN>"
    assert normalized["attempted_credentials"] == [{"token": "<QA_AUTH_TOKEN>"}, {"token": None}]
    assert normalized["content_discovery"] == record["content_discovery"]
    assert normalized["data"] == record["data"]


def test_oracle_generated_acl_ids_are_normalized_only_in_known_system_catalog():
    def finding(raw):
        return {
            "type": "high_entropy",
            "value": "OLAP_XS_ADMIN" + raw * 32 + "_acl",
            "fingerprint": raw * 64,
            "locations": [{"object": "table.XDB.XDB$H_INDEX", "source_kind": "content"}],
        }

    first = {"module": "oracle", "content_discovery": {"findings": [finding("a"), finding("b")]}}
    second = {"module": "oracle", "content_discovery": {"findings": [finding("c"), finding("d")]}}
    assert postrun._normalize_for_golden(first) == postrun._normalize_for_golden(second)
    assert len(postrun._normalize_for_golden(first)["content_discovery"]["findings"]) == 2
    user_data = copy.deepcopy(first)
    for row in user_data["content_discovery"]["findings"]:
        row["locations"][0]["object"] = "table.REDPOSTURE.ACCOUNTS"
    normalized_user = postrun._normalize_for_golden(user_data)["content_discovery"]["findings"]
    assert {row["value"] for row in normalized_user} == {
        row["value"] for row in user_data["content_discovery"]["findings"]
    }
    assert all(row["locations"][0]["object"] == "table.REDPOSTURE.ACCOUNTS" for row in normalized_user)
