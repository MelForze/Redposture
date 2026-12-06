"""Vendor contract regressions for additional VMware endpoint families."""

from __future__ import annotations

import json
from dataclasses import replace
from typing import Any

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.vmware_endpoints import ADAPTERS, coverage_matrix, detect_endpoint, parse_page
from redposture_core.vmware_inventory import _PRODUCTS

AVI: dict[str, Any] = {
    "current_time": "2026-11-27T00:00:00Z",
    "user_initial_setup": False,
    "welcome_workflow_complete": True,
    "version": {
        "product": "controller",
        "product_name": "Avi Vantage",
        "version": "30.2.1",
        "min_version": "21.1.1",
        "build": 1234,
        "date": "2026-01-01",
        "tag": "30.2.1-1234-20260101",
    },
}
VCD = """<?xml version="1.0"?><SupportedVersions xmlns="http://www.vmware.com/vcloud/versions"><VersionInfo><Version>39.1</Version><LoginUrl>https://vcd.test/api/sessions</LoginUrl></VersionInfo><VersionInfo><Version>38.0</Version><LoginUrl>https://vcd.test/api/sessions</LoginUrl></VersionInfo></SupportedVersions>"""
HCX = {
    "items": [
        {
            "serviceMeshId": "servicemesh-123",
            "name": "site-a-site-b",
            "isLocalMesh": True,
            "computeProfiles": [
                {"computeProfileId": "profile-a", "endpointId": "endpoint-a"},
                {"computeProfileId": "profile-b", "endpointId": "endpoint-b"},
            ],
            "services": [{"name": "INTERCONNECT"}],
        }
    ]
}
NODES = {
    "results": [
        {
            "id": "10000:901:54535703518889415",
            "entity_type": "NODE",
            "node_type": "PLATFORM_VM",
            "node_id": "I8T7CR167RJRVY1FAY74HYFDCZ",
            "ip_address": "10.220.232.214",
            "version": "6.10.0.1668532499",
        }
    ],
    "total_count": 1,
}
RECOVERY = {
    "hostname": "recovery.test",
    "product_name": "VMware Live Site Recovery",
    "product_build_number": "12345",
    "appliance_version": "9.0.0-10010",
    "appliance_build_number": "10010",
}


def http(value, **kwargs):
    body = value.encode() if isinstance(value, str) else json.dumps(value).encode()
    return HttpResponse(200, body, {}, **kwargs)


@pytest.mark.parametrize(
    ("name", "values", "product", "version", "build"),
    [
        ("avi", {"/api/initial-data": AVI}, "vmware.avi_load_balancer", "30.2.1", "1234"),
        ("cloud-director", {"/api/versions": VCD}, "vmware.cloud_director", None, None),
        ("hcx", {"/hybridity/api/interconnect/serviceMesh": HCX}, "vmware.hcx", None, None),
        (
            "vcf-operations-networks",
            {"/api/ni/info/version": {"api_version": "1.1.7"}, "/api/ni/infra/expanded-nodes": NODES},
            "vmware.vcf_operations_for_networks",
            "6.10.0.1668532499",
            None,
        ),
        ("live-site-recovery", {"/appliance": RECOVERY}, "vmware.live_recovery", "9.0.0-10010", "10010"),
        (
            "vsphere-replication",
            {"/appliance": {**RECOVERY, "product_name": "vSphere Replication"}},
            "vmware.vsphere_replication",
            "9.0.0-10010",
            "10010",
        ),
    ],
)
def test_documented_fingerprints(name, values, product, version, build):
    identity = detect_endpoint(name, values)
    assert identity is not None
    assert (identity.product, identity.version, identity.build) == (product, version, build)
    assert identity.evidence_paths == ADAPTERS[name].identity_paths
    expected = {
        "asset": "target",
        "product": product,
        "version": version,
        "build": build,
    }
    if name in {"live-site-recovery", "vsphere-replication"}:
        expected.update(
            version=None, build="12345", version_kind="appliance", appliance_version=version, appliance_build=build
        )
        assert identity.product_build == "12345" and identity.build == "10010"
    assert identity.to_inventory("target") == expected
    assert detect_endpoint(product, values) == identity


@pytest.mark.parametrize("name", ADAPTERS)
@pytest.mark.parametrize("payload", [{"version": "9.0.0"}, {"status": "ok"}, "<html>VMware Login</html>", {}, []])
def test_generic_version_or_http_success_never_confirms_product(name, payload):
    responses = dict.fromkeys(ADAPTERS[name].identity_paths, payload)
    assert detect_endpoint(name, responses) is None


@pytest.mark.parametrize(
    "modifier",
    [
        lambda reply: replace(reply, status=401),
        lambda reply: replace(reply, status=403),
        lambda reply: replace(reply, error="transport error"),
        lambda reply: replace(reply, truncated=True),
    ],
)
def test_http_errors_and_partial_bodies_cannot_be_fingerprints(modifier):
    assert detect_endpoint("avi", {"/api/initial-data": modifier(http(AVI))}) is None


def test_duplicate_json_keys_cannot_replace_identity_fields():
    reply = http(AVI)
    duplicate = replace(reply, body=reply.body[:-1] + b',"version":{"version":"1.0"}}')
    assert detect_endpoint("avi", {"/api/initial-data": duplicate}) is None


def test_avi_requires_brand_identity_and_build_shape():
    for details in (
        {**AVI["version"], "product_name": "Some Controller"},
        {**AVI["version"], "build": True},
        {**AVI["version"], "version": "latest"},
    ):
        assert detect_endpoint("avi", {"/api/initial-data": {**AVI, "version": details}}) is None
    assert detect_endpoint("avi", {"/api/initial-data": {"version": AVI["version"]}}) is None


def test_cloud_director_api_version_is_not_product_version():
    identity = detect_endpoint("cloud-director", {"/api/versions": http(VCD)})
    assert identity.version is None
    assert identity.version_kind == "unknown"
    assert identity.api_versions == ("39.1", "38.0")
    assert "supported_api_versions_are_not_product_versions" in identity.limitations


@pytest.mark.parametrize(
    "payload",
    [
        VCD.replace("http://www.vmware.com/vcloud/versions", "urn:unrelated"),
        VCD.replace("/api/sessions", "/login"),
        VCD.replace("https://vcd.test", "javascript:alert(1)"),
        '<!DOCTYPE foo [<!ENTITY expansion "x">]>' + VCD,
        VCD.replace("SupportedVersions", "Versions"),
        VCD.replace("39.1", "latest"),
    ],
)
def test_cloud_director_xml_identity_is_strict(payload):
    assert detect_endpoint("cloud-director", {"/api/versions": payload}) is None


def test_hcx_generic_and_empty_lists_do_not_establish_identity():
    for payload in (
        {"items": []},
        {"items": [{"id": "a", "name": "service"}]},
        {"items": [{**HCX["items"][0], "isLocalMesh": "true"}]},
    ):
        assert detect_endpoint("hcx", {"/hybridity/api/interconnect/serviceMesh": payload}) is None


def test_networks_requires_correlated_node_contract():
    assert detect_endpoint("vcf-operations-networks", {"/api/ni/info/version": {"api_version": "1.1.7"}}) is None
    generic = {"results": [{"id": "1", "version": "6.10.0"}]}
    assert (
        detect_endpoint(
            "vcf-operations-networks",
            {"/api/ni/info/version": {"api_version": "1.1.7"}, "/api/ni/infra/expanded-nodes": generic},
        )
        is None
    )
    wrong = {"results": [{**NODES["results"][0], "entity_type": "VirtualMachine"}]}
    assert (
        detect_endpoint(
            "vcf-operations-networks",
            {"/api/ni/info/version": {"api_version": "1.1.7"}, "/api/ni/infra/expanded-nodes": wrong},
        )
        is None
    )


def test_networks_proxy_version_is_not_assumed_to_be_platform_version():
    proxies = {"results": [{**NODES["results"][0], "node_type": "PROXY_VM"}]}
    identity = detect_endpoint(
        "vcf-operations-networks",
        {"/api/ni/info/version": {"api_version": "1.1.7"}, "/api/ni/infra/expanded-nodes": proxies},
    )
    assert identity is not None
    assert identity.version is None
    assert identity.api_versions == ("1.1.7",)


def test_recovery_and_replication_product_and_appliance_builds_do_not_mix():
    identity = detect_endpoint("live-site-recovery", {"/appliance": RECOVERY})
    assert identity.version_kind == "appliance"
    assert identity.build == "10010"
    assert identity.build != RECOVERY["product_build_number"]
    assert (
        detect_endpoint("live-site-recovery", {"/appliance": {**RECOVERY, "product_name": "vSphere Replication"}})
        is None
    )
    assert detect_endpoint("vsphere-replication", {"/appliance": RECOVERY}) is None


def test_avi_numbered_pages_and_real_total():
    source = ADAPTERS["avi"].sources[0]
    first = parse_page(
        source, {"count": 3, "results": [{"uuid": "a"}, {"uuid": "b"}]}, query={"page": 1, "page_size": 2}
    )
    assert first.complete is False
    assert first.next_query == {"page": 2, "page_size": 2}
    last = parse_page(source, {"count": 3, "results": [{"uuid": "c"}]}, query=first.next_query)
    assert last.complete is True
    assert last.next_query is None
    assert last.total == 3


def test_cloud_director_pages_preserve_total_and_page_size():
    source = ADAPTERS["cloud-director"].sources[0]
    first = parse_page(
        source,
        {"resultTotal": 2, "pageCount": 2, "page": 1, "pageSize": 1, "values": [{"id": "org1"}]},
        query={"page": 1, "pageSize": 1},
    )
    assert first.next_query == {"page": 2, "pageSize": 1}
    last = parse_page(
        source,
        {"resultTotal": 2, "pageCount": 2, "page": 2, "pageSize": 1, "values": [{"id": "org2"}]},
        query=first.next_query,
    )
    assert last.complete
    assert last.items[0]["id"] == "org2"


def test_cloud_director_cannot_end_before_declared_total():
    source = ADAPTERS["cloud-director"].sources[0]
    with pytest.raises(ValueError):
        parse_page(
            source,
            {
                "resultTotal": 300,
                "pageCount": 2,
                "page": 2,
                "pageSize": 128,
                "values": [{"id": str(i)} for i in range(128)],
            },
            query={"page": 2, "pageSize": 128},
        )
    last = parse_page(
        source,
        {"resultTotal": 300, "pageCount": 3, "page": 3, "pageSize": 128, "values": [{"id": str(i)} for i in range(44)]},
        query={"page": 3, "pageSize": 128},
    )
    assert last.complete and len(last.items) == 44


def test_cloud_director_uses_response_page_size_from_initial_page():
    source = ADAPTERS["cloud-director"].sources[0]
    first = parse_page(
        source, {"resultTotal": 3, "pageCount": 3, "page": 1, "pageSize": 1, "values": [{"id": "first"}]}
    )
    assert first.next_query == {"page": 2, "pageSize": 1}


def test_appliance_inventory_does_not_label_appliance_version_as_product():
    identity = detect_endpoint("live-site-recovery", {"/appliance": RECOVERY})
    assert identity is not None
    record = identity.to_inventory("target")
    assert record["version"] is None and record["build"] == RECOVERY["product_build_number"]
    assert record["appliance_version"] == RECOVERY["appliance_version"]
    assert record["appliance_build"] == RECOVERY["appliance_build_number"]
    assert record["version_kind"] == "appliance"


def test_network_cursor_is_encoded_as_parameter_not_followed_as_url():
    source = ADAPTERS["vcf-operations-networks"].sources[1]
    first = parse_page(
        source,
        {"results": [{"entity_id": "id1"}], "cursor": "https://other.test/steal", "total_count": 2},
        query={"size": 1},
    )
    assert first.next_query == {"size": 1, "cursor": "https://other.test/steal"}
    with pytest.raises(ValueError, match="repeated"):
        parse_page(
            source, {"results": [{"entity_id": "id2"}], "cursor": "https://other.test/steal"}, query=first.next_query
        )
    last = parse_page(source, {"results": [{"entity_id": "id2"}], "cursor": ""}, query=first.next_query)
    assert last.complete


def test_missing_initial_cursor_cannot_complete_an_advertised_larger_inventory():
    with pytest.raises(ValueError):
        parse_page(
            ADAPTERS["vcf-operations-networks"].sources[1], {"results": [{"entity_id": "one"}], "total_count": 2}
        )


@pytest.mark.parametrize(
    "payload",
    [
        {"error": "forbidden"},
        {"count": True, "results": []},
        {"count": 0, "results": [{"id": "unexpected"}]},
        {"count": 1, "results": []},
        {"count": 1, "results": ["not-an-object"]},
    ],
)
def test_bad_page_contracts_fail_instead_of_reporting_complete(payload):
    with pytest.raises(ValueError):
        parse_page(ADAPTERS["avi"].sources[0], payload)


def test_nonpaged_source_with_more_total_is_explicitly_incomplete():
    source = ADAPTERS["vcf-operations-networks"].sources[0]
    page = parse_page(source, {"results": [{"id": "node1"}], "total_count": 2})
    assert not page.complete
    assert page.next_query is None


def test_all_read_sources_are_get_paths_and_include_official_documentation():
    for adapter in ADAPTERS.values():
        assert adapter.identity_paths
        assert adapter.auth_scheme
        official = ("https://developer.broadcom.com/", "https://gemfire.dev/", "https://github.com/antrea-io/antrea/")
        assert all(url.startswith(official) for url in adapter.docs)
        for source in adapter.sources:
            assert source.method == "GET"
            assert source.path.startswith("/") and not source.path.startswith("//")
            assert source.docs.startswith(official)


def test_coverage_matrix_accounts_for_every_product_without_inventing_api_support():
    matrix = {row["product"]: row for row in coverage_matrix()}
    assert set(_PRODUCTS) <= matrix.keys()
    assert matrix["vmware.fusion"]["status"] == "local_inventory"
    assert matrix["vmware.vsphere"]["status"] == "component_inventory"
    assert matrix["vmware.vcenter_server"]["status"] == "existing_backend"
    assert matrix["vmware.avi_load_balancer"]["status"] == "endpoint_contract"
    assert matrix["vmware.tanzu_platform"]["status"] == "unsupported"
    assert all(row["reason"] for row in matrix.values())
