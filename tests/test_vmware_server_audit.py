"""Server-only VMware acceptance; SOAP mocks are not vendor appliances."""

from __future__ import annotations

import argparse
import io
import json
import threading
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from xml.sax.saxutils import escape

import pytest

from redposture_core import vmware_live as live
from redposture_core.cli import main
from redposture_core.cli_args import build_parser
from tests.test_vmware_live import ABOUT, about, response, soap


def test_matching_foreign_sessions_cannot_verify_the_requested_account(monkeypatch):
    service = live._xml(about(), "RetrieveServiceContent").find("{urn:vim25}returnval")
    login = soap("Login", "<returnval><key>foreign</key><userName>other</userName></returnval>")
    login.headers["Set-Cookie"] = 'vmware_soap_session="foreign"'
    identity = soap(
        "RetrievePropertiesEx",
        "<returnval><objects><propSet><name>currentSession</name><val>"
        "<key>foreign</key><userName>other</userName></val></propSet></objects></returnval>",
    )
    replies = iter([login, identity, soap("Logout", "")])
    calls = []

    def request(method, *_args, **_kwargs):
        calls.append(method)
        return next(replies)

    monkeypatch.setattr(live, "_vsphere_hosts", lambda *a, **k: {"status": "complete", "hosts": []})
    monkeypatch.setattr(live, "_vsphere_capabilities", lambda *a, **k: {})
    result = live._vsphere_auth(SimpleNamespace(soap=request), service, "root", "wrong", {})
    assert result["status"] == "unknown"
    assert calls[-1] == "Logout"


@pytest.mark.parametrize("status", [200, 401, 403, 429, 500])
def test_http_status_and_html_do_not_prove_invalid_soap_credentials(status):
    service = live._xml(about(), "RetrieveServiceContent").find("{urn:vim25}returnval")
    result = live._vsphere_auth(
        SimpleNamespace(soap=lambda *a, **k: response(b"<html>InvalidLoginFault</html>", status)),
        service,
        "root",
        "wrong",
        {},
    )
    assert result["status"] == "unknown"


@pytest.mark.parametrize(
    "options", [["--discover"], ["--discover-time", "1"], ["--api-token", "one"], ["--api-version", "1"]]
)
def test_server_cli_retires_nonserver_and_discovery_options(options):
    with pytest.raises(SystemExit) as error:
        build_parser().parse_args(["vmware", "-t", "https://server.invalid", *options])
    assert error.value.code == 2


def test_server_cli_exposes_default_credential_mode():
    args = build_parser().parse_args(["vmware", "-t", "https://server.invalid", "--defcreds", "--enum-cve"])
    assert args.defcreds and args.enum_cve and args._vmware_server_only
    assert args.discover is False


def test_generic_catalog_findings_are_not_lost_from_text_output():
    record = {
        "target": "https://server.invalid",
        "detected": True,
        "product": "vmware.esxi",
        "inventory": [{"version": "8.0.3", "build": "24022515"}],
        "auth": {"status": "not_requested"},
        "cve": {"status": "assessed", "findings": [{"id": "CVE-2099-1234", "status": "possible"}]},
    }
    output = io.StringIO()
    live._write({"targets": [record]}, "txt", output, args=argparse.Namespace(username=None))
    assert "CVE-2099-1234" in output.getvalue()


@pytest.fixture
def server_soap_mock():
    """Independent network dispatch for typed SOAP responses and pair isolation."""
    state = {
        "events": [],
        "sessions": {},
        "allowed": {("root", "VMware1!"), ("administrator@vsphere.local", "VMware123!")},
    }

    def fault(kind):
        return (
            f'<s:Envelope xmlns:s="{live._SOAP}"><s:Body><s:Fault><faultcode>ServerFaultCode</faultcode>'
            f'<detail><{kind} xmlns="{live._VIM}"/></detail></s:Fault></s:Body></s:Envelope>'
        ).encode()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args):
            pass

        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            node = ET.fromstring(raw).find(f"{{{live._SOAP}}}Body")[0]
            method = node.tag.removeprefix("{urn:vim25}")
            mode = self.path.strip("/").split("/")[0]
            username, password = node.findtext("{urn:vim25}userName"), node.findtext("{urn:vim25}password")
            cookie = self.headers.get("Cookie", "")
            state["events"].append(
                {"mode": mode, "method": method, "username": username, "password": password, "cookie": cookie}
            )
            status, headers = 200, {}
            if method == "RetrieveServiceContent":
                body = about().body
                if mode != "vcenter":
                    fields = {
                        **ABOUT,
                        "name": "VMware ESXi",
                        "apiType": "HostAgent",
                        "productLineId": {"esx": "esx", "esxio": "esxio", "hosted": "gsx"}.get(mode, "embeddedEsx"),
                        "build": "24585383" if mode == "fixed" else "24022515",
                    }
                    body = soap(
                        method,
                        '<returnval><rootFolder type="Folder">group-d1</rootFolder><sessionManager type="SessionManager">SessionManager</sessionManager><propertyCollector type="PropertyCollector">propertyCollector</propertyCollector><about>'
                        + "".join(f"<{k}>{escape(v)}</{k}>" for k, v in fields.items())
                        + "</about></returnval>",
                    ).body
                if mode == "foreign":
                    body = b"<html>VMware ESXi Login</html>"
                if mode == "nsx":
                    body = json.dumps({"node_version": "4.2.1", "product_version": "4.2.1"}).encode()
            elif method == "Login":
                assert not cookie, "a previous pair's session reached a new Login"
                if mode == "login-html":
                    status, body = 401, b"<html>InvalidLoginFault</html>"
                elif (username, password) not in state["allowed"]:
                    status, body = 500, fault("InvalidLoginFault")
                else:
                    key = "fixture-" + str(len(state["events"]))
                    principal = "other" if mode == "foreign-session" else username
                    state["sessions"][key] = principal
                    headers["Set-Cookie"] = f'vmware_soap_session="{key}"; Path=/'
                    body = soap(
                        method, f"<returnval><key>{key}</key><userName>{escape(principal)}</userName></returnval>"
                    ).body
            elif method == "Logout":
                key = cookie.split("=", 1)[-1].strip('"')
                if mode == "logout-error":
                    status, body = 503, b"unavailable"
                else:
                    state["sessions"].pop(key, None)
                    body = soap(method, "").body
            elif method in {"RetrievePropertiesEx", "ContinueRetrievePropertiesEx"}:
                key = cookie.split("=", 1)[-1].strip('"')
                principal = state["sessions"].get(key)
                if not principal:
                    status, body = 500, fault("NotAuthenticatedFault")
                elif "currentSession" in raw.decode():
                    if mode == "identity-denied":
                        status, body = 500, fault("NoPermissionFault")
                    else:
                        current = "other" if mode == "identity-mismatch" else principal
                        body = soap(
                            method,
                            f"<returnval><objects><propSet><name>currentSession</name><val><key>{key}</key><userName>{escape(current)}</userName></val></propSet></objects></returnval>",
                        ).body
                else:
                    fields = {
                        **ABOUT,
                        "apiType": "HostAgent",
                        "productLineId": "embeddedEsx",
                        "version": "8.0.3",
                        "build": "24022515",
                    }
                    info = "".join(f"<{k}>{escape(v)}</{k}>" for k, v in fields.items())
                    host = f'<objects><obj type="HostSystem">host-1</obj><propSet><name>name</name><val>esxi-one</val></propSet><propSet><name>summary.config.product</name><val>{info}</val></propSet></objects>'
                    body = soap(method, "<returnval>" + host + "</returnval>").body
            else:
                status, body = 500, fault("MethodNotFoundFault")
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header("Content-Type", "text/xml")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            self.close_connection = True

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", state
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def run_json(capsys, url, *options):
    assert main(["vmware", "-t", url, *options, "-f", "json", "--no-color"]) == 0
    text = capsys.readouterr().out
    assert "\x1b" not in text
    return json.loads(text)["targets"][0]


@pytest.mark.parametrize(
    "mode,product",
    [("esxi", "vmware.esxi"), ("esx", "vmware.esx"), ("esxio", "vmware.esxio"), ("vcenter", "vmware.vcenter_server")],
)
def test_cli_checks_all_defaults_with_separate_sessions_and_one_service_line(server_soap_mock, capsys, mode, product):
    base, state = server_soap_mock
    record = run_json(capsys, base + "/" + mode, "--defcreds")
    assert record["detected"] and record["product"] == product
    attempts = record["credential_attempts"]
    assert len(attempts) == len(live._VSPHERE_DEFAULT_CREDENTIALS)
    assert len({(a["username"], a["password"]) for a in attempts}) == len(attempts)
    assert {(a["username"], a["password"]) for a in attempts if a["status"] == "accepted"} == state["allowed"]
    assert all(a["session_cleanup"]["ok"] for a in attempts if a["status"] == "accepted")
    assert not state["sessions"]
    assert sum(e["method"] == "RetrieveServiceContent" for e in state["events"]) == 1
    assert all(e["mode"] == mode for e in state["events"])
    assert not any("host_inventory" in a for a in attempts)
    assert "discovery" not in record


def test_explicit_and_default_modes_are_separate_before_network(server_soap_mock, capsys):
    base, state = server_soap_mock
    with pytest.raises(SystemExit) as error:
        main(["vmware", "-t", base + "/esxi", "-u", "root", "-p", "VMware1!", "--defcreds"])
    assert error.value.code == 2 and not state["events"]
    assert "cannot be combined" in capsys.readouterr().err


def test_default_catalog_duplicates_are_not_attempted_twice(server_soap_mock, capsys, monkeypatch):
    base, state = server_soap_mock
    monkeypatch.setattr(
        live, "_VSPHERE_DEFAULT_CREDENTIALS", (("root", "VMware1!"), ("root", "bad"), ("root", "VMware1!"))
    )
    record = run_json(capsys, base + "/esxi", "--defcreds")
    assert len(record["credential_attempts"]) == 2
    assert sum(e["method"] == "Login" for e in state["events"]) == 2


@pytest.mark.parametrize(
    "mode,detected",
    [
        ("foreign", False),
        ("nsx", False),
        ("hosted", False),
        ("login-html", True),
        ("foreign-session", True),
        ("identity-mismatch", True),
        ("identity-denied", True),
    ],
)
def test_false_credentials_and_other_services_are_not_accepted(server_soap_mock, capsys, mode, detected):
    base, state = server_soap_mock
    record = run_json(capsys, base + "/" + mode, "-u", "root", "-p", "VMware1!")
    assert record["detected"] is detected
    if detected:
        assert record["credential_attempts"][0]["status"] == "unknown"
    else:
        assert not any(e["method"] == "Login" for e in state["events"])
    assert not state["sessions"]


def test_vcenter_cve_includes_observed_hosts_and_patched_build_is_not_possible(server_soap_mock, capsys):
    base, state = server_soap_mock
    record = run_json(capsys, base + "/vcenter", "-u", "root", "-p", "VMware1!", "--enum-cve")
    assert {r["product"] for r in record["inventory"]} == {"vmware.vcenter_server", "vmware.esxi"}
    rows = record["cve"]["vendor_advisories"]["assessments"]
    assert any(
        r["product"] == "vmware.esxi" and r["status"] == "possible" and r["asset"].endswith("#host-1") for r in rows
    )
    fixed = run_json(capsys, base + "/fixed", "--enum-cve")
    assert all(r["status"] == "not_candidate" for r in fixed["cve"]["vendor_advisories"]["assessments"])
    assert not state["sessions"]


def test_session_cleanup_failure_is_preserved_without_changing_proven_auth(server_soap_mock, capsys):
    base, _state = server_soap_mock
    record = run_json(capsys, base + "/logout-error", "-u", "root", "-p", "VMware1!")
    attempt = record["credential_attempts"][0]
    assert attempt["status"] == "accepted" and attempt["session_cleanup"] == {"attempted": True, "ok": False}


@pytest.mark.parametrize(
    "requested,actual,match",
    [
        ("root", "root", True),
        ("root", "other", False),
        ("root", "ROOT", False),
        ("administrator@vsphere.local", "VSPHERE.LOCAL\\Administrator", True),
        ("administrator@vsphere.local", "OTHER\\Administrator", False),
        ("administrator", "VSPHERE.LOCAL\\administrator", False),
    ],
)
def test_principal_normalization_keeps_account_and_domain(requested, actual, match):
    assert live._same_vsphere_principal(requested, actual) is match


@pytest.mark.parametrize("product", ["nsx", "avi", "gemfire", "antrea", "sddc-manager", "vcf-operations"])
def test_nonserver_selectors_are_not_public_cli_products(product):
    with pytest.raises(SystemExit) as error:
        build_parser().parse_args(["vmware", "-t", "https://server.invalid", "--product", product])
    assert error.value.code == 2


def test_cancel_between_pairs_closes_the_owner_and_never_starts_the_next(monkeypatch):
    closed = []
    client = SimpleNamespace(cancelled=False, base="https://server.invalid", config=object(), probes=[])
    children = []

    def factory(base, config):
        assert base == client.base and config is client.config
        child = SimpleNamespace(pool=SimpleNamespace(close=lambda: closed.append(True)), probes=[])
        children.append(child)
        return child

    def authenticate(*_args, **_kwargs):
        client.cancelled = True
        return {"status": "accepted", "identity": "root", "session_cleanup": {"attempted": True, "ok": True}}

    monkeypatch.setattr(live, "_Client", factory)
    monkeypatch.setattr(live, "_vsphere_auth", authenticate)
    args = argparse.Namespace(username=None, password=None, defcreds=True, enum_cve=False)
    result = {"vmware_metadata": {}, "inventory": []}
    assert live._server_auth(client, None, args, result)["status"] == "accepted"
    assert len(result["credential_attempts"]) == len(children) == len(closed) == 1


@pytest.mark.parametrize("color", [False, True])
def test_all_pair_states_use_airflow_colors_and_one_service_header(monkeypatch, color):
    monkeypatch.setenv("FORCE_COLOR", "1")
    record = {
        "target": "https://server.invalid",
        "detected": True,
        "product": "vmware.esxi",
        "inventory": [{"version": "8.0.3", "build": "24022515"}],
        "auth": {"status": "accepted"},
        "credential_attempts": [
            {"username": "root", "password": "accepted", "status": "accepted"},
            {"username": "root", "password": "rejected", "status": "rejected"},
            {"username": "root", "password": "unverified", "status": "unknown", "reason": "identity_not_verified"},
        ],
    }
    stream = io.StringIO()
    live._write({"targets": [record]}, "txt", stream, color=color)
    text = stream.getvalue()
    assert text.count("VMware API") == 1
    assert text.count("root:accepted") == text.count("root:rejected") == text.count("root:unverified") == 1
    if color:
        assert "\x1b[1;92m[+]\x1b[0m \x1b[1;38;5;196mroot:accepted\x1b[0m" in text
        assert "\x1b[1;38;5;196m[-]\x1b[0m \x1b[1;97mroot:rejected\x1b[0m" in text
        assert "\x1b[1;38;5;208m(unverified:identity not verified)\x1b[0m" in text
        assert "\x1b[1;94mVMWARE\x1b[0m" in text
        assert "\x1b[1;96m[*]\x1b[0m \x1b[1;97mVMware API\x1b[0m" in text
    else:
        assert "\x1b" not in text


@pytest.mark.parametrize("format", ["txt", "json"])
def test_saved_cli_reports_keep_all_pairs_and_have_no_ansi(server_soap_mock, tmp_path, monkeypatch, format):
    base, state = server_soap_mock
    monkeypatch.setenv("FORCE_COLOR", "1")
    output = tmp_path / ("report." + format)
    assert main(["vmware", "-t", base + "/esxi", "--defcreds", "-o", str(output), "-f", format]) == 0
    text = output.read_text()
    assert "\x1b" not in text and "VMware1!" in text and "VMware123!" in text
    assert output.stat().st_mode & 0o777 == 0o600
    if format == "json":
        assert len(json.loads(text)["targets"][0]["credential_attempts"]) == len(live._VSPHERE_DEFAULT_CREDENTIALS)
    else:
        assert text.count("VMware API") == 1 and text.count("[+]") == 2
    assert not state["sessions"]


def test_duplicate_targets_do_not_repeat_default_logins(server_soap_mock, capsys):
    base, state = server_soap_mock
    record = run_json(capsys, base + "/esxi," + base + "/esxi", "--defcreds")
    assert record["detected"]
    assert sum(e["method"] == "Login" for e in state["events"]) == len(live._VSPHERE_DEFAULT_CREDENTIALS)
