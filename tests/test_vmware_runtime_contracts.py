"""End-to-end runtime decisions with deterministic vendor-shaped transports.

These are API contracts, not appliance evidence. Actual socket/TLS/proxy and
simulator checks are separate; no Docker fixture files are imported by CI.
"""

from __future__ import annotations

import argparse
import base64
import json
import threading
import time
import xml.etree.ElementTree as ET
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from redposture_core import vmware_live as live
from redposture_core.clients.http_api import HttpClientConfig, HttpResponse
from redposture_core.vmware_reader import JsonRead
from redposture_core.vmware_runtime import CURRENT_RUN, VmwareRun


def reply(value: Any, status: int = 200) -> HttpResponse:
    return HttpResponse(status, json.dumps(value).encode(), {})


def arguments(product: str, **options: Any) -> argparse.Namespace:
    values = dict(
        product=product,
        username="reader",
        password="fixture-pass",
        discover=True,
        discover_time=30,
        enum_cve=True,
        api_token=None,
        api_version=None,
    )
    values.update(options)
    return argparse.Namespace(**values)


@pytest.mark.parametrize("product", ["nsx", "vcf-operations", "sddc-manager"])
@pytest.mark.parametrize("source_mode", ["pages", "denied", "unsupported", "repeat"])
def test_protected_product_identity_sources_and_session_cleanup(monkeypatch, product, source_mode):
    events = []
    token = ".".join(
        ["fixture", base64.urlsafe_b64encode(b'{"sub":"reader","scope":["VIEWER"]}').decode().rstrip("="), "signature"]
    )

    class Pool:
        def __init__(self, **_kwargs):
            self.closed = False

        def request(self, method, url, **options):
            path, query = urlsplit(url).path, parse_qs(urlsplit(url).query)
            headers = options.get("headers", {})
            authorized = "Authorization" in headers
            events.append((method, path, options))
            if path.endswith("/token/release") or path.endswith("/refresh-token"):
                if path.endswith("/refresh-token"):
                    assert method == "DELETE" and json.loads(options["body"]) == "owned-refresh"
                return reply({})
            if path.endswith("/token/acquire"):
                return reply({"token": "owned-ops-token"})
            if path == "/v1/tokens":
                return reply({"accessToken": token, "refreshToken": {"id": "owned-refresh"}}, 201)
            if not authorized:
                return reply({}, 401)
            if path == "/api/v1/node/version":
                return reply({"node_version": "4.2.1", "product_version": "4.2.1"})
            if path.endswith("/versions/current"):
                return reply(
                    {
                        "releaseName": "VCF Operations 9",
                        "major": 9,
                        "minor": 0,
                        "minorMinor": 0,
                        "patch": 0,
                        "buildNumber": 1234,
                    }
                )
            if path == "/v1/sddc-managers":
                return reply({"elements": [{"id": "sddc-1", "fqdn": "sddc.fixture", "version": "5.2.1"}]})
            if path.endswith("/user-info"):
                return reply({"user_name": "reader", "roles_for_paths": [{"path": "/", "roles": []}]})
            if path.endswith("/currentuser"):
                return reply({"username": "reader", "id": "reader-id"})
            # The identity read must succeed before collection can begin.
            if path == "/v1/users" and not any(
                p == path and "Authorization" in o.get("headers", {}) for _, p, o in events[:-1]
            ):
                return reply({"elements": [{"name": "reader"}]})
            if source_mode in {"denied", "unsupported"}:
                return reply({}, 403 if source_mode == "denied" else 404)
            if product == "nsx":
                value: dict[str, Any] = {
                    "results": [{"password": "fixture-first-password" if not query else "fixture-tail-password"}]
                }
                if not query or source_mode == "repeat":
                    value["cursor"] = "next-page"
                return reply(value)
            if product == "sddc-manager":
                number = 0 if source_mode == "repeat" else int(query.get("pageNumber", ["0"])[0])
                return reply(
                    {
                        "elements": [{"password": "fixture-page-password"}],
                        "pageMetadata": {"pageNumber": number, "totalPages": 2},
                    }
                )
            number = 0 if source_mode == "repeat" else int(query.get("page", ["0"])[0])
            return reply(
                {
                    "resourceList": [{"password": "fixture-resource-password"}],
                    "pageInfo": {"page": number, "pageSize": 1, "totalCount": 2},
                }
            )

        request_once = request

        def close(self):
            self.closed = True

    monkeypatch.setattr(live, "HttpSessionPool", Pool)
    result = live._collect("https://fixture", HttpClientConfig(), arguments(product))
    assert result["detected"] and result["auth"]["status"] == "accepted"
    assert result["auth_required"] is True
    assert result["discovery"]["source"] == "authenticated"
    assert result["sources"]
    if source_mode == "pages":
        assert all(s["read"] == 2 and s["complete"] for s in result["sources"])
        assert result["discovery"]["findings"]
    else:
        assert all(not s["complete"] for s in result["sources"])
    if product != "nsx":
        assert events[-1][1].endswith("/release" if product == "vcf-operations" else "/refresh-token")
        assert events[-1][2].get("replay_safe") is None


def test_sddc_token_subject_mismatch_still_revokes_refresh_token():
    calls = []
    token = "fixture." + base64.urlsafe_b64encode(b'{"sub":"someone-else"}').decode().rstrip("=") + ".sig"
    responses = iter([reply({}, 401), reply({"accessToken": token, "refreshToken": "refresh-id"}, 201), reply({})])

    def request(path, **kwargs):
        calls.append((path, kwargs))
        return next(responses)

    result = live._sddc_auth(SimpleNamespace(request=request), "reader", "pass", {})
    assert result["status"] == "unknown" and result["reason"] == "token_principal_unverified"
    assert calls[-1][0] == "/v1/tokens/refresh-token"
    assert json.loads(calls[-1][1]["body"]) == "refresh-id"
    assert calls[-1][1]["cleanup"] is True


def test_cancel_closes_registered_pool_and_waits_for_owned_cleanup():
    run = VmwareRun()
    closed = threading.Event()

    class Pool:
        def close(self):
            closed.set()

    owner = SimpleNamespace(pool=Pool(), cancelled=False)

    # Owners are identity-hashable, unlike SimpleNamespace.
    class Owner:
        pool = owner.pool
        cancelled = False

    client = Owner()
    run.register(client)

    def finish():
        assert closed.wait(1)
        assert client.cancelled
        run.finish(client)

    worker = threading.Thread(target=finish)
    worker.start()
    run.cancel()
    worker.join(1)
    assert not worker.is_alive()
    late = Owner()
    run.register(late)
    assert late.cancelled
    run.finish(late)


def test_run_context_registration_is_removed_on_collection_failure(monkeypatch):
    run = VmwareRun()
    monkeypatch.setattr(live, "_probe", lambda *_args: (_ for _ in ()).throw(ValueError("bad fixture")))
    marker = CURRENT_RUN.set(run)
    try:
        with pytest.raises(ValueError, match="bad fixture"):
            live._collect("https://fixture", HttpClientConfig(), arguments("nsx"))
        assert not run._owners
    finally:
        CURRENT_RUN.reset(marker)


def test_extended_large_identity_uses_owned_stream_before_confirmation(monkeypatch):
    calls = []
    identity = {
        "current_time": "2026-11-27T00:00:00Z",
        "user_initial_setup": False,
        "welcome_workflow_complete": True,
        "version": {
            "product": "controller",
            "product_name": "Avi Vantage",
            "version": "30.2.1",
            "build": 1234,
            "min_version": "21.1.1",
            "date": "2026-11-27",
            "tag": "fixture-build",
        },
    }

    class Pool:
        def __init__(self, **_kwargs):
            pass

        def request(self, method, url, **options):
            if url.endswith("/api/initial-data"):
                if "Authorization" not in options.get("headers", {}):
                    return reply({}, 401)
                return HttpResponse(200, b'{"current_time":', {}, truncated=True)
            return reply({}, 404)

        def close(self):
            pass

    def stream(pool, url, **options):
        calls.append((url, options))
        return JsonRead(reply({}), identity, True, None)

    monkeypatch.setattr(live, "HttpSessionPool", Pool)
    monkeypatch.setattr(live, "read_json_document", stream)
    record = live._collect("https://fixture", HttpClientConfig(), arguments("avi", api_version="30.2.1"))
    assert record["detected"] and record["auth"]["status"] == "accepted"
    assert record["auth_required"] is True
    assert len(calls) == 1 and calls[0][1]["headers"]["Authorization"].startswith("Basic ")


def soap_response(method: str, inner: str) -> HttpResponse:
    return HttpResponse(200, live._soap(method + "Response", inner), {})


def service_content():
    return ET.fromstring(
        '<returnval xmlns="urn:vim25"><rootFolder type="Folder">group-root</rootFolder>'
        '<propertyCollector type="PropertyCollector">pc</propertyCollector>'
        '<authorizationManager type="AuthorizationManager">auth</authorizationManager>'
        "<about><apiType>VirtualCenter</apiType></about></returnval>"
    )


@pytest.mark.parametrize("product", list(live.ADAPTERS))
def test_api_version_header_is_product_scoped(product):
    headers = live._extended_headers(product, arguments(product, api_version="39.1", api_token="fixture-token"))
    assert ("X-Avi-Version" in headers) is (product == "avi")
    assert ("version=39.1" in headers["Accept"]) is (product == "cloud-director")


def test_growing_probe_catalog_allows_inspection_before_more_requests(monkeypatch):
    class Pool:
        def __init__(self, **kwargs):
            pass

        def request(self, *args, **kwargs):
            return reply({}, 401)

        def close(self):
            pass

    monkeypatch.setattr(live, "HttpSessionPool", Pool)
    client = live._Client("https://fixture", HttpClientConfig())
    client.request("/first")
    assert client.probes[-1]["status"] == 401
    client.request("/second")
    assert len(client.probes) == 2


def test_host_catalog_is_published_after_its_rows_are_complete():
    def soap(*args, **kwargs):
        return soap_response(
            "RetrievePropertiesEx",
            '<returnval><objects><obj type="HostSystem">host-1</obj>'
            "<propSet><name>name</name><val>fixture-host</val></propSet></objects></returnval>",
        )

    metadata = live._ApiCatalog()
    result = live._vsphere_hosts(SimpleNamespace(soap=soap), service_content(), "session", metadata)
    assert len(result["hosts"]) == 1
    assert len(metadata["/sdk/HostSystem/summary.config.product"]) == 1


@pytest.mark.parametrize("product", ["nsx", "vcf-operations", "sddc-manager"])
@pytest.mark.parametrize("anonymous", [False, True])
def test_core_anonymous_boundary_is_measured_without_credentials(monkeypatch, product, anonymous):
    class Pool:
        def __init__(self, **options):
            pass

        def request(self, method, url, **options):
            path = urlsplit(url).path
            if path.endswith("/node/version"):
                return reply({"node_version": "4.2.1", "product_version": "4.2.1"})
            if path.endswith("/versions/current"):
                return reply(
                    {
                        "releaseName": "VCF Operations 9",
                        "major": 9,
                        "minor": 0,
                        "minorMinor": 0,
                        "patch": 0,
                        "buildNumber": 123,
                    }
                )
            if path == "/v1/sddc-managers":
                return reply({"elements": [{"id": "one", "fqdn": "sddc.fixture", "version": "5.2.1"}]})
            info = (
                {"user_name": "guest", "roles": []}
                if product == "nsx"
                else {"username": "guest", "id": "guest-id"}
                if product == "vcf-operations"
                else {"elements": [{"name": "guest"}]}
            )
            return reply(info, 200 if anonymous else 401)

        def close(self):
            pass

    monkeypatch.setattr(live, "HttpSessionPool", Pool)
    result = live._collect(
        "https://fixture", HttpClientConfig(), arguments(product, username=None, password=None, discover=False)
    )
    assert result["detected"]
    assert result["auth_required"] is (not anonymous)
    assert result["auth"]["status"] == ("anonymous" if anonymous else "not_requested")


@pytest.mark.parametrize("product", ["nsx", "vcf-operations", "sddc-manager"])
def test_public_rest_identity_does_not_block_anonymous_discovery(monkeypatch, product):
    class Pool:
        def __init__(self, **options):
            pass

        def request(self, method, url, **options):
            assert "Authorization" not in options.get("headers", {})
            path = urlsplit(url).path
            if path.endswith("/node/version"):
                return reply({"node_version": "4.2.1", "product_version": "4.2.1"})
            if path.endswith("/versions/current"):
                return reply(
                    {
                        "releaseName": "VCF Operations 9",
                        "major": 9,
                        "minor": 0,
                        "minorMinor": 0,
                        "patch": 0,
                        "buildNumber": 123,
                    }
                )
            if path == "/v1/sddc-managers":
                return reply({"elements": [{"id": "one", "fqdn": "sddc.fixture", "version": "5.2.1"}]})
            if path.endswith("/user-info"):
                return reply({"user_name": "guest", "roles": []})
            if path.endswith("/currentuser"):
                return reply({"username": "guest", "id": "guest-id"})
            if path == "/v1/users":
                return reply({"elements": [{"name": "guest"}]})
            return reply({"password": "fixture-public-source-password-92ab"})

        def close(self):
            pass

    monkeypatch.setattr(live, "HttpSessionPool", Pool)
    result = live._collect("https://fixture", HttpClientConfig(), arguments(product))
    assert result["auth"]["status"] == "anonymous" and result["auth_required"] is False
    assert result["discovery"]["source"] == "anonymous"
    assert "fixture-public-source-password-92ab" in {f["value"] for f in result["discovery"]["findings"]}


@pytest.mark.parametrize("anonymous", [False, True])
@pytest.mark.parametrize("username", [None, "reader"])
def test_vsphere_authentication_boundary_uses_anonymous_property_probe(monkeypatch, anonymous, username):
    calls = []
    svc = service_content()
    ET.SubElement(svc, "{urn:vim25}sessionManager", {"type": "SessionManager"}).text = "sm"
    about = svc.find("{urn:vim25}about")
    for key, value in {
        "vendor": "VMware, Inc.",
        "name": "VMware vCenter Server",
        "fullName": "VMware vCenter Server 8.0.3",
        "version": "8.0.3",
        "build": "24022515",
        "apiVersion": "8.0.3.0",
        "productLineId": "vpx",
    }.items():
        ET.SubElement(about, "{urn:vim25}" + key).text = value

    class Pool:
        def __init__(self, **options):
            pass

        def request(self, method, url, **options):
            body = options["body"]
            document = ET.fromstring(body)
            api = document.find("{" + live._SOAP + "}Body")[0].tag.split("}")[-1]
            calls.append((api, options))
            if api == "RetrieveServiceContent":
                return soap_response(api, ET.tostring(svc, encoding="unicode"))
            if api == "Login":
                result = soap_response(api, "<returnval><key>owned</key><userName>reader</userName></returnval>")
                result.headers["Set-Cookie"] = 'vmware_soap_session="owned"'
                return result
            if api in {"Logout", "CancelRetrievePropertiesEx", "HasUserPrivilegeOnEntities"}:
                return soap_response(api, "")
            if b"<pathSet>currentSession" in body:
                return soap_response(
                    api,
                    "<returnval><objects><propSet><name>currentSession</name><val><key>owned</key><userName>reader</userName></val></propSet></objects></returnval>",
                )
            if not options.get("headers", {}).get("Cookie") and not anonymous:
                return HttpResponse(
                    500,
                    b'<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><detail><NotAuthenticatedFault xmlns="urn:vim25"/></detail></s:Fault></s:Body></s:Envelope>',
                    {},
                )
            cursor = "<token>owned-probe-cursor</token>" if b"<maxObjects>1</" in body else ""
            return soap_response(
                api,
                "<returnval>"
                + cursor
                + '<objects><obj type="HostSystem">host-1</obj><propSet><name>name</name><val>host-one</val></propSet></objects></returnval>',
            )

        request_once = request

        def close(self):
            pass

    monkeypatch.setattr(live, "HttpSessionPool", Pool)
    result = live._collect(
        "https://fixture",
        HttpClientConfig(),
        arguments("vsphere", username=username, password="fixture-pass" if username else None, discover=False),
    )
    assert result["detected"] and result["auth_required"] is (not anonymous)
    assert result["auth"]["status"] == ("accepted" if username else "anonymous" if anonymous else "not_requested")
    assert sum(api == "Login" for api, _ in calls) == int(username is not None)
    assert sum(api == "CancelRetrievePropertiesEx" for api, _ in calls) == int(anonymous)


def test_discovery_reads_hcx_details_from_catalog_ids_not_returned_urls(monkeypatch):
    calls = []
    item = {
        "serviceMeshId": "mesh-1",
        "name": "mesh",
        "isLocalMesh": True,
        "computeProfiles": [
            {"computeProfileId": "one", "endpointId": "a"},
            {"computeProfileId": "two", "endpointId": "b"},
        ],
        "services": [{"name": "INTERCONNECT"}],
        "url": "https://other.invalid/credentials",
    }

    class Pool:
        def __init__(self, **kwargs):
            pass

        def request(self, method, url, **options):
            calls.append(url)
            if "x-hm-authorization" not in options.get("headers", {}):
                return reply({}, 401)
            if url.endswith("/serviceMesh/mesh-1"):
                return reply({"configuration": {"password": "fixture-detail-only-password-14bc"}})
            return reply({"items": [item, item]})

        def close(self):
            pass

    monkeypatch.setattr(live, "HttpSessionPool", Pool)
    result = live._collect(
        "https://fixture", HttpClientConfig(), arguments("hcx", username=None, password=None, api_token="owned-token")
    )
    assert {f["value"] for f in result["discovery"]["findings"]} == {"fixture-detail-only-password-14bc"}
    assert calls.count("https://fixture/hybridity/api/interconnect/serviceMesh/mesh-1") == 1
    assert all(url.startswith("https://fixture/") for url in calls)


@pytest.mark.parametrize("ending", ["complete", "repeat", "missing", "broken"])
def test_vsphere_property_pages_preserve_scope_and_failure(ending):
    sent = []

    class Pool:
        def request_stream(self, method, url, **options):
            sent.append(options["body"])
            api = "RetrievePropertiesEx" if len(sent) == 1 else "ContinueRetrievePropertiesEx"
            token = "<token>page-two</token>" if len(sent) == 1 or ending == "repeat" else ""
            missing = (
                "<missingSet><path>config.extraConfig</path><fault><NoPermission/></fault></missingSet>"
                if ending == "missing"
                else ""
            )
            data = soap_response(
                api,
                "<returnval>"
                + token
                + "<objects><obj>vm-1</obj>"
                + missing
                + "<propSet><name>config.extraConfig</name><val><OptionValue>"
                "<key>guestinfo.password</key><value>fixture-source-password</value>"
                "</OptionValue></val></propSet></objects></returnval>",
            ).body
            options["on_response"](200, {})
            if ending == "broken" and len(sent) == 2:
                data = data[:-40]
            options["on_chunk"](data)
            return HttpResponse(200, b"", {})

    client = SimpleNamespace(
        pool=Pool(),
        base="https://fixture",
        config=HttpClientConfig(),
        deadline=time.monotonic() + 10,
        cancelled=False,
        sources=[],
        probes=[],
        source_errors={},
    )
    metadata = {}
    live._vsphere_sources(client, service_content(), "session-cookie", metadata)
    assert len(sent) == 2 and b"ContinueRetrievePropertiesEx" in sent[1]
    receipt = client.sources[0]
    assert receipt["complete"] is (ending == "complete")
    assert receipt["scope"] == "visible_vm_host_properties"
    assert "/sdk/properties/page/0" in metadata
    if ending != "complete":
        assert receipt.get("error")


@pytest.mark.parametrize("conflict", [False, True])
def test_vsphere_effective_privileges_are_batched_and_conflicts_unknown(conflict):
    sent = []

    def soap(method, content, **options):
        assert method == "HasUserPrivilegeOnEntities"
        document = ET.fromstring(live._soap(method, content))
        entities = document.findall(".//{urn:vim25}entities")
        assert len(entities) <= 64
        sent.append(content)
        rows = []
        for entity in entities:
            values = "".join(
                "<privAvailability><privId>"
                + p
                + "</privId><isGranted>"
                + ("true" if p == "System.View" else "false")
                + "</isGranted></privAvailability>"
                for p in ("System.View", "System.Read", "Host.Config.Settings", "VirtualMachine.Interact.PowerOn")
            )
            if conflict:
                values += (
                    "<privAvailability><privId>System.View</privId><isGranted>false</isGranted></privAvailability>"
                )
            rows.append(f'<returnval><entity type="HostSystem">{entity.text}</entity>{values}</returnval>')
        return soap_response(method, "".join(rows))

    result = live._vsphere_capabilities(
        SimpleNamespace(soap=soap),
        service_content(),
        "cookie",
        "reader",
        {"hosts": [{"id": f"host-{i}"} for i in range(65)]},
    )
    assert len(sent) == 2
    assert result["status"] == ("partial" if conflict else "complete")
    assert len(result["observations"]) == 65 * 4 and result["unreported"] == 0
    values = {r["granted"] for r in result["observations"]}
    assert values == ({None, False} if conflict else {True, False})


def test_cancelled_privilege_probe_stops_before_next_batch():
    calls = []
    client = SimpleNamespace(cancelled=False)

    def soap(method, content, **options):
        calls.append(method)
        client.cancelled = True
        return soap_response(method, "")

    client.soap = soap
    result = live._vsphere_capabilities(
        client, service_content(), "owned", "reader", {"hosts": [{"id": f"host-{i}"} for i in range(65)]}
    )
    assert calls == ["HasUserPrivilegeOnEntities"]
    assert result["status"] == "partial" and result["unreported"] == 260


def test_cancelled_detail_collection_retains_first_response_and_stops():
    items = [
        {
            "serviceMeshId": f"mesh-{i}",
            "name": "mesh",
            "isLocalMesh": True,
            "computeProfiles": [{"computeProfileId": "p", "endpointId": "e"}],
            "services": [],
        }
        for i in range(2)
    ]
    details = []

    class Client:
        base = "https://fixture"
        cancelled = False
        sources = []

        def request(self, path, **options):
            if "x-hm-authorization" not in options.get("headers", {}):
                return reply({}, 401)
            if "/serviceMesh/mesh-" in path:
                details.append(path)
                self.cancelled = True
                return reply({"password": "fixture-completed-detail-password-92bc"})
            return reply({"items": items})

    client = Client()
    client.sources = []
    record = {"detected": False, "vmware_metadata": {}}
    live._collect_extended(client, arguments("hcx", username=None, password=None, api_token="provided"), record)
    assert len(details) == 1 and details[0].endswith("mesh-0")
    assert record["vmware_metadata"][details[0]]["password"] == "fixture-completed-detail-password-92bc"
    assert client.sources[0]["complete"] is False and client.sources[0]["error"] == "cancelled"
