"""Protocol, identity and transport boundaries for explicit VMware API targets."""

from __future__ import annotations

import argparse
import io
import json
import re
from dataclasses import replace
from typing import Any

import pytest

from redposture_core import vmware_live as live
from redposture_core.clients.http_api import HttpClientConfig, HttpResponse

ABOUT = {
    "name": "VMware vCenter Server",
    "fullName": "VMware vCenter Server 8.0.3 build-24022515",
    "vendor": "VMware, Inc.",
    "version": "8.0.3",
    "build": "24022515",
    "apiType": "VirtualCenter",
    "apiVersion": "8.0.3.0",
    "productLineId": "vpx",
}
NSX = {"node_version": "4.2.1.0.0.24304122", "product_version": "4.2.1.0.0.24304122"}
OPS = {
    "releaseName": "VCF Operations 9.0.0.0",
    "major": 9,
    "minor": 0,
    "minorMinor": 0,
    "patch": 0,
    "buildNumber": 24642391,
}


def response(value: Any, status: int = 200, **kwargs: Any) -> HttpResponse:
    body = value if isinstance(value, bytes) else json.dumps(value).encode()
    return HttpResponse(status, body, kwargs.pop("headers", {}), **kwargs)


def soap(method: str, inner: str) -> HttpResponse:
    return response(
        f'<s:Envelope xmlns:s="{live._SOAP}"><s:Body><{method}Response xmlns="urn:vim25">'
        f"{inner}</{method}Response></s:Body></s:Envelope>".encode()
    )


def about() -> HttpResponse:
    fields = "".join(f"<{key}>{value}</{key}>" for key, value in ABOUT.items())
    return soap(
        "RetrieveServiceContent",
        '<returnval><rootFolder type="Folder">group-d1</rootFolder>'
        '<sessionManager type="SessionManager">SessionManager</sessionManager>'
        '<propertyCollector type="PropertyCollector">propertyCollector</propertyCollector>'
        f"<about>{fields}</about></returnval>",
    )


class FakeClient:
    base = "https://vmware.test"

    def __init__(self, replies: list[HttpResponse]) -> None:
        self.replies = iter(replies)
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def request(self, path: str, **kwargs: Any) -> HttpResponse:
        self.calls.append((path, kwargs))
        return next(self.replies)

    def soap(self, method: str, content: str, **kwargs: Any) -> HttpResponse:
        return self.request(method, body=content, **kwargs)


def args(**kwargs: Any) -> argparse.Namespace:
    options = dict(
        targets="https://vmware.test",
        product="auto",
        timeout=3.0,
        retries=0,
        workers=1,
        insecure=False,
        tls_ca=None,
        proxy=None,
        username=None,
        password=None,
        output_format="json",
        output=None,
        no_color=True,
        enum_cve=False,
        discover=False,
        discover_time=900.0,
    )
    options.update(kwargs)
    return argparse.Namespace(**options)


@pytest.mark.parametrize(
    ("product", "payload", "canonical", "version", "build"),
    [
        ("vsphere", about(), "vmware.vcenter_server", "8.0.3", "24022515"),
        ("nsx", response(NSX), "vmware.nsx", "4.2.1.0.0.24304122", None),
        (
            "sddc-manager",
            response({"elements": [{"id": "id-1", "version": "5.2.1.0", "fqdn": "sddc.test"}]}),
            "vmware.sddc_manager",
            "5.2.1.0",
            None,
        ),
        ("vcf-operations", response(OPS), "vmware.vcf_operations", "9.0.0.0", "24642391"),
    ],
)
def test_documented_identity_shapes(product, payload, canonical, version, build):
    client = FakeClient([payload])
    rows, metadata, _service = live._probe(client, product)
    assert len(rows) == 1
    assert (rows[0].product, rows[0].version, rows[0].build) == (canonical, version, build)
    assert metadata


@pytest.mark.parametrize("product", list(live._PRODUCTS))
@pytest.mark.parametrize("payload", [{"version": "9.0.0"}, {"status": "ok"}, b"<html>VMware Login</html>"])
def test_generic_200_cannot_confirm_vmware(product, payload):
    assert not live._probe(FakeClient([response(payload)]), product)[0]


def test_duplicate_json_identity_fields_and_utf16_entity_documents_are_rejected():
    assert live._json(response(b'{"node_version":"4.2.1","product_version":"4.2.1","product_version":"4.2.2"}')) is None
    payload = (
        '<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE a [<!ENTITY x "InvalidLoginFault">]>'
        '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>&x;</s:Body></s:Envelope>'
    ).encode("utf-16")
    assert live._xml(response(payload), "Login") is None
    assert live._invalid_login(response(payload)) is False


def test_inconsistent_soap_product_and_unsafe_xml_rejected():
    wrong_vendor = replace(about(), body=about().body.replace(b"VMware, Inc.", b"Other Vendor"))
    assert not live._probe(FakeClient([wrong_vendor]), "vsphere")[0]
    malicious = replace(about(), body=b'<!DOCTYPE x [<!ENTITY boom "8.0.3">]>' + about().body)
    assert not live._probe(FakeClient([malicious]), "vsphere")[0]
    assert not live._probe(FakeClient([replace(about(), truncated=True)]), "vsphere")[0]


def test_nsx_numeric_node_and_product_versions_required():
    for value in (
        {"node_version": "Linux", "product_version": "4.2.1"},
        {"node_version": "4.2.1", "product_version": "release"},
    ):
        assert not live._probe(FakeClient([response(value)]), "nsx")[0]


@pytest.mark.parametrize(
    ("status", "identity", "expected"),
    [
        (200, {"user_name": "auditor", "roles": [{"role": "auditor"}]}, "accepted"),
        (200, {"user_name": "other", "roles": [{"role": "auditor"}]}, "unknown"),
        (200, {"user_name": "auditor", "roles_for_paths": [{"path": "/", "roles": [{"role": "auditor"}]}]}, "accepted"),
        (200, {"user_name": "auditor"}, "unknown"),
        (200, {"status": "ok"}, "unknown"),
        (401, {"error": "unauthorized"}, "rejected"),
        (403, {"error": "forbidden"}, "unknown"),
    ],
)
def test_nsx_auth_requires_protected_matching_identity(status, identity, expected):
    client = FakeClient([response({}, 401), response(identity, status)])
    metadata: dict[str, Any] = {}
    result = live._nsx_auth(client, "auditor", "pass", metadata)
    assert result["status"] == expected
    assert "Authorization" not in client.calls[0][1]["headers"]
    assert client.calls[1][1]["headers"]["Authorization"].startswith("Basic ")


def test_nsx_anonymous_identity_does_not_attribute_credentials():
    client = FakeClient([response({"user_name": "guest", "roles": []})])
    result = live._nsx_auth(client, "auditor", "pass", {})
    assert result["status"] == "anonymous"
    assert len(client.calls) == 1
    assert "Authorization" not in client.calls[0][1]["headers"]


def test_nsx_generic_public_page_does_not_receive_credentials():
    client = FakeClient([response(b"<html>login</html>")])
    result = live._nsx_auth(client, "auditor", "pass", {})
    assert result["status"] == "unknown"
    assert len(client.calls) == 1


def test_ops_token_released_after_identity_failure_and_long_tokens_supported():
    token = "x" * 2048
    client = FakeClient(
        [response({}, 401), response({"token": token}), response({"username": "other", "id": "id1"}), response({})]
    )
    result = live._ops_auth(client, "auditor", "pass", {})
    assert result["status"] == "unknown"
    assert client.calls[-1][0] == "/suite-api/api/auth/token/release"
    assert client.calls[-1][1]["headers"]["Authorization"] == "vRealizeOpsToken " + token
    assert client.calls[-1][1]["session_change"] is True


def test_ops_identity_validation_success_excludes_token_from_metadata():
    client = FakeClient(
        [
            response({}, 401),
            response({"token": "secret-token"}),
            response({"username": "auditor", "id": "id1"}),
            response({}),
        ]
    )
    metadata: dict[str, Any] = {}
    result = live._ops_auth(client, "auditor", "pass", metadata)
    assert result == {"status": "accepted", "auth_required": True, "identity": "auditor"}
    assert "secret-token" not in json.dumps(metadata)


def test_ops_public_identity_does_not_trigger_login():
    client = FakeClient([response({"username": "auditor", "id": "id1"})])
    assert live._ops_auth(client, "auditor", "pass", {})["status"] == "anonymous"
    assert len(client.calls) == 1


def test_invalidlogin_requires_real_soap_fault():
    assert not live._invalid_login(response(b"<html>InvalidLoginFault</html>", 500))
    fault = response(
        f'<s:Envelope xmlns:s="{live._SOAP}"><s:Body><s:Fault><detail>'
        '<InvalidLoginFault xmlns="urn:vim25"/></detail></s:Fault></s:Body></s:Envelope>'.encode(),
        500,
    )
    assert live._invalid_login(fault)


def test_transport_config_scope_and_no_login_redirects(monkeypatch):
    created: list[Any] = []

    class Pool:
        def __init__(self, **options):
            self.options = options
            self.calls = []
            created.append(self)

        def request(self, *call, **options):
            self.calls.append((call, options))
            return response({})

        def request_once(self, *call, **options):
            self.calls.append((call, options))
            return response({})

    monkeypatch.setattr(live, "HttpSessionPool", Pool)
    client = live._Client(
        "https://vmware.test/prefix", HttpClientConfig(timeout=6, retries=7, insecure=True, ca_file="custom-ca")
    )
    client.request("/api/v1/node/version")
    client.soap("Login", "", session_change=True)
    pool = created[0]
    assert pool.options == {"timeout": 6, "retries": 7, "insecure": True, "ca_file": "custom-ca", "proxy": None}
    assert pool.calls[0][1]["allow_cross_origin_redirects"] is False
    assert pool.calls[0][1]["preserve_authorization_on_cross_origin"] is False
    assert pool.calls[1][0] == ("POST", "https://vmware.test/prefix/sdk")
    assert "replay_safe" not in pool.calls[1][1]


def test_targets_file_prefix_and_duplicate_targets_preserved(monkeypatch, tmp_path, capsys):
    target_file = tmp_path / "targets.txt"
    target_file.write_text("https://vmware.test/prefix/sdk\nhttps://vmware.test/prefix/sdk\nhttp://second.test:8443\n")
    collected: list[str] = []

    def collect(base, _config, _args):
        collected.append(base)
        return {"target": base}

    monkeypatch.setattr(live, "_collect", collect)
    assert live.run_live_vmware(args(targets=str(target_file), retries=8), None) == 0
    assert collected == ["https://vmware.test/prefix", "http://second.test:8443"]
    report = json.loads(capsys.readouterr().out)
    assert len(report["targets"]) == 2


@pytest.mark.parametrize(
    "endpoint", ["/api/initial-data", "/api/versions", "/appliance", "/hybridity/api/interconnect/serviceMesh"]
)
def test_extra_identity_endpoint_urls_keep_only_the_mount(monkeypatch, capsys, endpoint):
    collected = []

    def collect(base, _config, _args):
        collected.append(base)
        return {"target": base}

    monkeypatch.setattr(live, "_collect", collect)
    assert live.run_live_vmware(args(targets="https://vmware.test/mount" + endpoint), None) == 0
    capsys.readouterr()
    assert collected == ["https://vmware.test/mount"]


@pytest.mark.parametrize(
    "overrides",
    [
        {"username": "auditor"},
        {"password": "pass"},
        {"timeout": float("nan")},
        {"timeout": 0.0},
        {"retries": -1},
        {"workers": 0},
        {"targets": "https://auditor:pass@vmware.test"},
        {"targets": "https://vmware.test?token=secret"},
    ],
)
def test_invalid_inputs_fail_before_network(monkeypatch, overrides, capsys):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("network should not be reached")

    monkeypatch.setattr(live, "_collect", forbidden)
    assert live.run_live_vmware(args(**overrides), None) == 2
    assert "[error] VMware live:" in capsys.readouterr().err


def test_existing_report_never_overwritten(monkeypatch, tmp_path):
    output = tmp_path / "report.json"
    output.write_text("original")
    monkeypatch.setattr(live, "_collect", lambda *_args: {"target": "https://vmware.test"})
    assert live.run_live_vmware(args(output=str(output)), None) == 2
    assert output.read_text() == "original"


def test_cookie_selects_only_vmware_session_from_multiple_set_cookie_headers():
    reply = response(
        {},
        headers={
            "Set-Cookie": 'loadbalancer=route-1; Path=/\nvmware_soap_session="session-value"; Path=/sdk; Secure; HttpOnly'
        },
    )
    assert live._session_cookie(reply) == 'vmware_soap_session="session-value"'
    ambiguous = response({}, headers={"Set-Cookie": "vmware_soap_session=one\nvmware_soap_session=two"})
    assert live._session_cookie(ambiguous) is None


@pytest.mark.parametrize("color", [False, True])
def test_live_txt_credential_palette_and_complete_finding_values(monkeypatch, color):
    monkeypatch.setenv("FORCE_COLOR", "1")
    target = {
        "target": "https://vmware.test",
        "detected": True,
        "product": "vmware.nsx",
        "inventory": [{"version": "4.2.1", "build": None}],
        "auth": {"status": "accepted"},
        "discovery": {
            "status": "partial",
            "findings": [{"type": "password", "value": "whole-secret", "object_path": "/config/password"}],
        },
    }
    stream = io.StringIO()
    live._write({"targets": [target]}, "txt", stream, color=color, args=args(username="reader", password="pass"))
    text = stream.getvalue()
    plain = re.sub(r"\x1b\[[0-9;]*m", "", text)
    assert 'Value="whole-secret" Place="/config/password"' in plain
    assert plain.index('Value="whole-secret"') < plain.index("Discover Complete")
    if color:
        assert "\x1b[1;92m[+]" in text and "\x1b[1;38;5;196mreader:pass" in text
    else:
        assert "\x1b" not in text and "[+] reader:pass" in text


def test_vsphere_hosts_cursor_pages_keep_completed_hosts():
    service = live._xml(about(), "RetrieveServiceContent").find("{urn:vim25}returnval")
    first = soap(
        "RetrievePropertiesEx",
        '<returnval><token>page-2</token><objects><obj type="HostSystem">host-1</obj><propSet><name>name</name><val>esxi-1</val></propSet></objects></returnval>',
    )
    second = soap(
        "ContinueRetrievePropertiesEx", '<returnval><objects><obj type="HostSystem">host-2</obj></objects></returnval>'
    )
    metadata = {}
    client = FakeClient([first, second])
    result = live._vsphere_hosts(client, service, "session-cookie", metadata)
    assert result["status"] == "complete"
    assert [host["id"] for host in result["hosts"]] == ["host-1", "host-2"]
    assert client.calls[1][0] == "ContinueRetrievePropertiesEx"
    assert "<token>page-2</token>" in client.calls[1][1]["body"]
    assert metadata["/sdk/HostSystem/summary.config.product"] == result["hosts"]


def test_soap_identity_mismatch_cannot_accept_and_always_logs_out():
    service = live._xml(about(), "RetrieveServiceContent").find("{urn:vim25}returnval")
    login = soap("Login", "<returnval><key>session-one</key><userName>auditor</userName></returnval>")
    login = replace(login, headers={"Set-Cookie": 'vmware_soap_session="session-one"; Path=/sdk'})
    identity = soap(
        "RetrievePropertiesEx",
        "<returnval><objects><propSet><name>currentSession</name><val>"
        "<key>different-session</key><userName>auditor</userName></val></propSet></objects></returnval>",
    )
    client = FakeClient([login, identity, soap("Logout", "")])
    result = live._vsphere_auth(client, service, "auditor", "pass", {})
    assert result["status"] == "unknown"
    assert [method for method, _kwargs in client.calls] == ["Login", "RetrievePropertiesEx", "Logout"]
    assert client.calls[-1][1]["session_change"] is True


def test_missing_product_identity_never_sends_credentials(monkeypatch, capsys):
    calls: list[tuple[str, dict[str, Any]]] = []

    class Pool:
        def __init__(self, **_options):
            pass

        def request(self, method, url, **options):
            calls.append((url, options))
            return response(b"<html>VMware Login</html>")

        def close(self):
            pass

    monkeypatch.setattr(live, "HttpSessionPool", Pool)
    assert live.run_live_vmware(args(username="auditor", password="secret"), None) == 0
    record = json.loads(capsys.readouterr().out)["targets"][0]
    assert not record["detected"]
    assert record["auth"]["status"] == "unknown"
    assert len(calls) == 4 + sum(len(adapter.identity_paths) for adapter in live.ADAPTERS.values())
    assert all(
        "Authorization" not in options.get("headers", {}) and b"secret" not in (options.get("body") or b"")
        for _url, options in calls
    )


def test_cve_reports_missing_catalog_coverage_and_discovery_scope(monkeypatch):
    class Pool:
        def __init__(self, **_options):
            pass

        def request(self, _method, _url, **_options):
            return response(NSX)

        def close(self):
            pass

    monkeypatch.setattr(live, "HttpSessionPool", Pool)
    record = live._collect("https://vmware.test", HttpClientConfig(), args(product="nsx", enum_cve=True, discover=True))
    assert record["cve"]["status"] == "assessed"
    assert record["cve"]["reason"] == "selected_vendor_advisories"
    assert any(row["status"] == "possible" for row in record["cve"]["vendor_advisories"]["assessments"])
    assert record["discovery"]["scope"] == "collected_api_metadata_only"
    assert record["discovery"]["remote_inventory_complete"] is False
    assert record["discovery"]["status"] == "partial"


def test_real_http_redirect_never_sends_authorization_to_second_origin():
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    received: list[dict[str, str]] = []

    class Sink(BaseHTTPRequestHandler):
        def do_GET(self):
            received.append(dict(self.headers))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"user_name":"auditor","roles":[]}')

        def log_message(self, *_args):
            pass

    sink = ThreadingHTTPServer(("127.0.0.1", 0), Sink)

    class Origin(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.headers.get("Authorization"):
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{sink.server_port}/identity")
            else:
                self.send_response(401)
            self.end_headers()

        def log_message(self, *_args):
            pass

    origin = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
    threads = [threading.Thread(target=server.serve_forever, daemon=True) for server in (sink, origin)]
    for thread in threads:
        thread.start()
    client = live._Client(f"http://127.0.0.1:{origin.server_port}", HttpClientConfig(timeout=2))
    try:
        result = live._nsx_auth(client, "auditor", "secret", {})
        assert result["status"] == "unknown"
        assert received == []
        assert client.probes[-1]["error"] == "redirect_not_accepted"
    finally:
        client.pool.close()
        for server in (origin, sink):
            server.shutdown()
            server.server_close()
        for thread in threads:
            thread.join(timeout=2)
