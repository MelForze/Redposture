"""Antrea controller and Kubernetes list contracts observed on native v2.7.0."""

from __future__ import annotations

import copy
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core import vmware_live as live
from redposture_core.vmware_endpoints import ADAPTERS, detect_endpoint, parse_page

PATH = "/apis/system.antrea.io/v1beta1/controllerinfos"
INFO: dict[str, Any] = {
    "kind": "AntreaControllerInfoList",
    "apiVersion": "system.antrea.io/v1beta1",
    "metadata": {},
    "items": [
        {
            "metadata": {"name": "antrea-controller"},
            "version": "v2.7.0",
            "podRef": {"kind": "Pod", "name": "antrea-controller-qa", "namespace": "kube-system"},
            "nodeRef": {"kind": "Node", "name": "qa-node"},
            "networkPolicyControllerInfo": {},
            "connectedAgentNum": 1,
            "apiPort": 10349,
            "controllerConditions": [{"type": "ControllerHealthy", "status": "True"}],
        }
    ],
}


def test_native_controller_info_confirms_antrea_not_the_kubernetes_version() -> None:
    identity = detect_endpoint("antrea", {PATH: INFO})
    assert identity is not None
    assert (identity.product, identity.version, identity.build) == ("vmware.antrea", "2.7.0", None)
    assert "antrea_runtime_evidence_does_not_identify_a_commercial_vmware_distribution" in identity.limitations


@pytest.mark.parametrize("status", ["True", "False", "Unknown"])
def test_unhealthy_controller_is_still_the_same_product(status: str) -> None:
    value = copy.deepcopy(INFO)
    value["items"][0]["controllerConditions"][0]["status"] = status
    assert detect_endpoint("antrea", {PATH: value}) is not None


@pytest.mark.parametrize(
    "key,value",
    [
        ("version", None),
        ("version", "vunknown"),
        ("version", "v1.36.1 Kubernetes"),
        ("apiPort", True),
        ("apiPort", 0),
        ("apiPort", 65536),
        ("connectedAgentNum", True),
        ("connectedAgentNum", -1),
        ("podRef", {}),
        ("nodeRef", {}),
        ("metadata", {"name": "unrelated"}),
        ("networkPolicyControllerInfo", []),
        ("controllerConditions", []),
        ("controllerConditions", [{"type": "Ready", "status": "True"}]),
        ("controllerConditions", [{"type": "ControllerHealthy", "status": True}]),
    ],
)
def test_incomplete_or_untyped_controller_info_is_not_positive_evidence(key, value) -> None:
    payload = copy.deepcopy(INFO)
    payload["items"][0][key] = value
    assert detect_endpoint("antrea", {PATH: payload}) is None


@pytest.mark.parametrize(
    "change", ["wrong-group", "wrong-kind", "continued", "empty", "duplicate", "generic-kubernetes"]
)
def test_service_identity_is_not_inferred_from_generic_or_incomplete_api(change: str) -> None:
    value = copy.deepcopy(INFO)
    if change == "wrong-group":
        value["apiVersion"] = "v1"
    elif change == "wrong-kind":
        value["kind"] = "PodList"
    elif change == "continued":
        value["metadata"]["continue"] = "opaque"
    elif change == "empty":
        value["items"] = []
    elif change == "duplicate":
        value["items"] *= 2
    else:
        value = {"major": "1", "minor": "36", "gitVersion": "v1.36.1"}
    assert detect_endpoint("antrea", {PATH: value}) is None


def resource_page(**metadata):
    return {
        "apiVersion": "crd.antrea.io/v1beta1",
        "kind": "NetworkPolicyList",
        "metadata": metadata,
        "items": [{"metadata": {"name": "qa"}}],
    }


def policy_source():
    return next(s for s in ADAPTERS["antrea"].sources if s.path == "/apis/crd.antrea.io/v1beta1/networkpolicies")


def test_continue_is_opaque_preserves_selectors_and_resource_snapshot() -> None:
    cursor = "https://not-a-target.invalid/?opaque=cursor"
    page = parse_page(
        policy_source(),
        resource_page(resourceVersion="123", remainingItemCount=2, **{"continue": cursor}),
        query={"limit": 100, "labelSelector": "app=qa"},
    )
    assert not page.complete and page.snapshot == "123"
    assert page.next_query == {"limit": 100, "labelSelector": "app=qa", "continue": cursor}
    final = parse_page(policy_source(), resource_page(resourceVersion="123"), query=page.next_query)
    assert final.complete and final.next_query is None and final.snapshot == "123"


@pytest.mark.parametrize(
    "metadata",
    [
        {"continue": True},
        {"continue": "same"},
        {"remainingItemCount": 2},
        {"remainingItemCount": True},
        {"remainingItemCount": -1},
        {"continue": "next", "remainingItemCount": 0},
        {"resourceVersion": 1},
    ],
)
def test_invalid_or_missing_continuation_does_not_claim_complete(metadata) -> None:
    with pytest.raises(ValueError):
        parse_page(policy_source(), resource_page(**metadata), query={"continue": "same"})


@pytest.mark.parametrize("limit", [True, 0, -1, "bad"])
def test_invalid_limit_is_not_silently_coerced(limit) -> None:
    with pytest.raises(ValueError):
        parse_page(policy_source(), resource_page(), query={"limit": limit})


def test_wrong_list_group_and_status_objects_are_not_inventory() -> None:
    for body in [
        {"kind": "Status", "status": "Failure"},
        {**resource_page(), "kind": "PodList"},
        {**resource_page(), "apiVersion": "v1"},
    ]:
        with pytest.raises(ValueError):
            parse_page(policy_source(), body)


def test_antrea_token_uses_only_bearer_auth() -> None:
    headers = live._extended_headers("antrea", SimpleNamespace(api_token="qa-token", api_version=None, username=None))
    assert headers == {"Accept": "application/json", "Authorization": "Bearer qa-token"}


@pytest.mark.parametrize("changed", [False, True])
def test_runtime_marks_changed_resource_snapshot_partial(monkeypatch, changed: bool) -> None:
    from urllib.parse import parse_qs, urlsplit

    from redposture_core.clients.http_api import HttpResponse

    client = SimpleNamespace(sources=[], base="https://qa.invalid")
    args = SimpleNamespace(product="antrea", username=None, api_token=None, api_version=None, discover=True)
    result = {"vmware_metadata": {}, "auth": {"status": "not_requested"}}
    sources = {s.path: s for s in ADAPTERS["antrea"].sources}

    def read(_client, path, **_kwargs):
        parsed = urlsplit(path)
        if parsed.path == PATH:
            value = copy.deepcopy(INFO)
        elif parsed.path == policy_source().path:
            second = "continue" in parse_qs(parsed.query)
            value = resource_page(resourceVersion="changed" if changed and second else "original")
            if not second:
                value["metadata"]["continue"] = "opaque-next-page"
        else:
            source = sources[parsed.path]
            value = {
                "apiVersion": "/".join(source.path.split("/")[2:4]),
                "kind": source.paging.response_kind,
                "metadata": {},
                "items": [],
            }
        return HttpResponse(status=200, body=b"", headers={}), value

    monkeypatch.setattr(live, "_read_json", read)
    live._collect_extended(client, args, result)
    receipt = next(s for s in client.sources if s["endpoint"] == policy_source().path)
    assert receipt["objects_read"] == 2 and receipt["read"] == 2
    assert receipt["complete"] is (not changed)
    if changed:
        assert receipt["inventory_changed"] and receipt["error"] == "inventory_changed"
