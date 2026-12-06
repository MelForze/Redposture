"""Malformed protocol evidence must stay partial/unconfirmed, preserving rows."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from types import SimpleNamespace

import pytest

from redposture_core import vmware_live as live
from redposture_core.clients.http_api import HttpResponse

ABOUT = {
    "name": "VMware vCenter Server",
    "fullName": "VMware vCenter Server 8.0.3",
    "vendor": "VMware, Inc.",
    "version": "8.0.3",
    "build": "24022515",
    "apiType": "VirtualCenter",
    "apiVersion": "8.0.3.0",
    "productLineId": "vpx",
}


def soap(method, inner):
    return HttpResponse(200, live._soap(method + "Response", inner), {})


def service():
    return ET.fromstring(
        '<returnval xmlns="urn:vim25"><rootFolder type="Folder">root</rootFolder>'
        '<sessionManager type="SessionManager">sm</sessionManager>'
        '<propertyCollector type="PropertyCollector">pc</propertyCollector></returnval>'
    )


@pytest.mark.parametrize("name", ["vendor", "version", "apiType", "productLineId"])
def test_duplicate_about_fields_cannot_confirm_identity(name):
    about = (
        "<about><"
        + name
        + ">ambiguous</"
        + name
        + ">"
        + "".join(f"<{k}>{v}</{k}>" for k, v in ABOUT.items())
        + "</about>"
    )
    client = SimpleNamespace(
        base="https://fixture",
        soap=lambda *a, **k: soap("RetrieveServiceContent", "<returnval>" + about + "</returnval>"),
    )
    assert live._probe(client, "vsphere")[0] == []


@pytest.mark.parametrize("method", ["RetrieveServiceContent", "Login", "RetrievePropertiesEx"])
def test_ambiguous_soap_singletons_are_not_typed_success(method):
    response = soap(method, "<returnval>one</returnval><returnval>two</returnval>")
    assert live._xml(response, method) is None
    valid = soap(method, "<returnval/>")
    payload = valid.body.replace(
        b"</soap:Envelope>",
        b"<soap:Body>"
        + live._soap(method + "Response", "<returnval/>").split(b"<soap:Body>")[1].split(b"</soap:Body>")[0]
        + b"</soap:Body></soap:Envelope>",
    )
    assert live._xml(HttpResponse(200, payload, {}), method) is None


def test_nested_or_ambiguous_invalidlogin_is_not_credential_rejection():
    head = b'<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>'
    tail = b"</s:Body></s:Envelope>"
    nested = b'<s:Fault><detail><OtherFault xmlns="urn:vim25"><InvalidLoginFault/></OtherFault></detail></s:Fault>'
    assert not live._invalid_login(HttpResponse(500, head + nested + tail, {}))
    actual = b'<s:Fault><detail><InvalidLoginFault xmlns="urn:vim25"/></detail></s:Fault>'
    assert live._invalid_login(HttpResponse(500, head + actual + tail, {}))
    assert not live._invalid_login(HttpResponse(500, head + actual + actual + tail, {}))


@pytest.mark.parametrize("where", ["Login", "currentSession"])
def test_duplicate_soap_session_identity_never_accepts_and_logs_out(where):
    calls = []
    login = "<key>owned</key><userName>reader</userName>"
    current = login
    if where == "Login":
        login = "<userName>other</userName>" + login
    else:
        current = "<userName>other</userName>" + current

    def request(method, content, **options):
        calls.append(method)
        if method == "Login":
            response = soap(method, "<returnval>" + login + "</returnval>")
            response.headers["Set-Cookie"] = 'vmware_soap_session="owned"'
            return response
        if "currentSession" in content:
            return soap(
                method,
                "<returnval><objects><propSet><name>currentSession</name><val>"
                + current
                + "</val></propSet></objects></returnval>",
            )
        return soap(method, "<returnval/>")

    result = live._vsphere_auth(SimpleNamespace(soap=request), service(), "reader", "fixture-pass", {})
    assert result["status"] != "accepted"
    assert calls[-1] == "Logout"


@pytest.mark.parametrize("fault", ["invalid-reference", "missing-property", "duplicate-reference"])
def test_host_list_faults_keep_observed_rows_without_claiming_complete(fault):
    row = (
        '<objects><obj type="HostSystem">host-1</obj><propSet><name>name</name><val>esxi-one</val></propSet></objects>'
    )
    extra = {
        "invalid-reference": '<objects><obj type="Folder">foreign</obj></objects>',
        "missing-property": '<objects><obj type="HostSystem">host-2</obj><missingSet><path>summary.config.product</path><fault><NoPermission/></fault></missingSet></objects>',
        "duplicate-reference": row,
    }[fault]
    client = SimpleNamespace(
        soap=lambda *a, **k: soap("RetrievePropertiesEx", "<returnval>" + row + extra + "</returnval>")
    )
    result = live._vsphere_hosts(client, service(), "owned-session", {})
    assert result["status"] == "partial" and result.get("reason")
    assert result["hosts"][0]["id"] == "host-1"
    assert len([h["id"] for h in result["hosts"]]) == len({h["id"] for h in result["hosts"]})


@pytest.mark.parametrize(
    "product,extra",
    [
        ("nsx", {"cursor": 123}),
        ("nsx", {"cursor": True}),
        ("sddc-manager", {"pageMetadata": {"pageNumber": 0, "totalPages": "2"}}),
        ("sddc-manager", {"pageMetadata": {"pageNumber": -1, "totalPages": 2}}),
        ("sddc-manager", {"pageMetadata": {"pageNumber": 0, "totalPages": 2.5}}),
        ("vcf-operations", {"pageInfo": {"page": 0, "pageSize": 0, "totalCount": 2}}),
        ("vcf-operations", {"pageInfo": {"page": "0", "pageSize": 1, "totalCount": 2}}),
        ("vcf-operations", {"pageInfo": {"page": 0, "pageSize": 1, "totalCount": -2}}),
    ],
)
def test_malformed_continuation_keeps_read_page_but_not_complete(product, extra):
    payload = {"password": "fixture-closed-page-secret-83ab", **extra}

    class Client:
        sources = []
        source_errors = {}

        def request(self, path, **options):
            return HttpResponse(200, json.dumps(payload).encode(), {})

    client = Client()
    client.sources = []
    metadata = {}
    live._collect_sources(client, product, {}, metadata)
    assert metadata and all(r["read"] == 1 and not r["complete"] and r.get("error") for r in client.sources)


@pytest.mark.parametrize(
    "product,payload",
    [
        ("nsx", {"results": [{"id": "one"}], "result_count": 3}),
        (
            "sddc-manager",
            {"elements": [{"id": "one"}], "pageMetadata": {"pageNumber": 0, "totalPages": 1, "totalElements": 3}},
        ),
        ("vcf-operations", {"resourceList": [{"id": "one"}], "pageInfo": {"page": 0, "pageSize": 10, "totalCount": 3}}),
    ],
)
def test_source_total_cannot_certify_unobserved_rows(product, payload):
    class Client:
        source_errors = {}
        sources = []

        def request(self, *args, **options):
            return HttpResponse(200, json.dumps(payload).encode(), {})

    client = Client()
    client.sources = []
    live._collect_sources(client, product, {}, {})
    assert all(not s["complete"] and s.get("error") for s in client.sources)
