"""Independent HTTP identity must survive unrelated metadata/API failures."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from tests.test_https_service_transport_matrix import _ADDITIONAL, _https_reference
from tests.test_network_fingerprint_matrix import HTTP_PRODUCTS
from tests.test_scan_accuracy import _run_cli, _scan_command
from tests.test_scan_http_proxy import _command

# Preserve the complete product proof, including corroborating endpoints that
# distinguish generic JSON/OIDC from a product. Other API reads are unavailable.
# No credential writes are served.
PRIMARY = {
    "airflow": {"/api/v1/version", "/api/v2/version"},
    "consul": {"/v1/agent/self", "/v1/status/leader", "/v1/status/peers", "/v1/agent/members"},
    "docker": {"/_ping", "/version"},
    "elastic": {"/", "/_cluster/health"},
    "etcd": {"/version"},
    "gitlab": {"/api/v4/version"},
    "grafana": {"/api/health"},
    "jenkins": {"/api/json"},
    "keycloak": {"/realms/master", "/realms/master/.well-known/openid-configuration"},
    "vault": {"/v1/sys/health"},
    "nomad": {"/v1/agent/self", "/v1/status/leader"},
    "jupyter": {"/api", "/api/status"},
    "kubeapi": {"/version", "/api", "/apis"},
    "minio": {"/"},
    "proxmox": {"/api2/json/access", "/api2/json/version"},
    "qdrant": {"/"},
    "rabbitmq": {"/api/overview"},
    "docker-registry": {"/v2/"},
    "harbor": {"/v2/", "/api/v2.0/systeminfo"},
    "nexus": {"/v2/", "/service/rest/v1/status"},
    "spark": {"/json/"},
    "yarn": {"/ws/v1/cluster/info"},
    "portainer": {"/", "/api/system/status", "/api/status"},
    "zabbix": {"/api_jsonrpc.php"},
    "veeam": {"/api/v1/serverInfo"},
    "ksc": {"/api/v1.0/HostGroup.GetStaticInfo"},
    "awx": {"/api/", "/api/v2/", "/api/v2/ping/"},
    "splunk": {"/services/server/info"},
    "graylog": {"/api/cluster"},
    "netbox": {"/api/", "/api/status/"},
    "fleetdm": {"/api/v1/fleet/version"},
    "vmware": {"/sdk"},
    "wazuh": {"/", "/manager/info"},
}


@pytest.mark.parametrize("mode", ["direct", "proxychains4"])
@pytest.mark.parametrize("module", (*HTTP_PRODUCTS, *_ADDITIONAL))
@pytest.mark.parametrize(
    "fault", ["broken-auth-url", "unused-redirect-url", "auxiliary-503", "auxiliary-broken-redirect"]
)
def test_http_identity_survives_unrelated_failure_family(
    tmp_path: Path, mtls_material: dict[str, Path], module: str, mode: str, fault: str
) -> None:
    mutated: list[str] = []

    def transform(method: str, path: str, reply: bytes) -> bytes:
        if fault in {"auxiliary-503", "auxiliary-broken-redirect"}:
            if urlsplit(path).path in PRIMARY[module]:
                return reply
            mutated.append(path)
            if fault == "auxiliary-broken-redirect":
                return b"HTTP/1.1 303 Fixture\r\nLocation: https://[\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            body = b'{"message":"controlled optional endpoint unavailable"}'
            return (
                f"HTTP/1.1 503 Fixture\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                + body
            )
        head, separator, body = reply.partition(b"\r\n\r\n")
        field = b"WWW-Authenticate" if fault == "broken-auth-url" else b"Location"
        value = b'Bearer realm="https://[",service="container_registry"' if fault == "broken-auth-url" else b"https://["
        lines = [line for line in head.split(b"\r\n") if not line.lower().startswith(field.lower() + b":")]
        mutated.append(path)
        return b"\r\n".join(lines) + b"\r\n" + field + b": " + value + separator + body

    with (
        _https_reference(module, mtls_material, transform=transform) as (port, requests, _names),
        _command(tmp_path, mode) as (host, prefix, extra, _proxy),
    ):
        report = _run_cli(prefix + _scan_command(f"https://{host}:{port}/", module, extra + ["--timeout", "2"]))
    print(json.dumps({"module": module, "mode": mode, "fault": fault, "mutated_paths": mutated}))
    assert report["checks"] == report["identified"] == 1, json.dumps(report)
    assert requests and not any(auth for _, _, auth in requests)
    if not fault.startswith("auxiliary-"):
        assert mutated


@pytest.mark.parametrize("mode", ["direct", "proxychains4"])
@pytest.mark.parametrize(
    "module,required_path",
    [
        ("consul", "/v1/status/leader"),
        ("docker", "/_ping"),
        ("keycloak", "/realms/master"),
        ("nomad", "/v1/status/leader"),
        ("portainer", "/"),
    ],
)
def test_missing_required_identity_evidence_does_not_invent_confirmation(
    tmp_path: Path, mtls_material: dict[str, Path], mode: str, module: str, required_path: str
) -> None:
    def transform(_method: str, path: str, reply: bytes) -> bytes:
        candidate = urlsplit(path).path
        if candidate == required_path or (module == "keycloak" and candidate.endswith(required_path)):
            return b"HTTP/1.1 503 Fixture\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        return reply

    with (
        _https_reference(module, mtls_material, transform=transform) as (port, requests, _names),
        _command(tmp_path, mode) as (host, prefix, extra, _proxy),
    ):
        report = _run_cli(prefix + _scan_command(f"https://{host}:{port}/", module, extra + ["--timeout", "2"]))
    assert report["checks"] == 1 and report["identified"] == 0, json.dumps(report)
    assert requests and not any(auth for _, _, auth in requests)
