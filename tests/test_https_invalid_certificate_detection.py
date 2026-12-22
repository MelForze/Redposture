"""Certificate trust errors must not block permissive service discovery."""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import MappingProxyType

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from redposture_core.clients.http_session import HttpSessionPool
from tests.test_https_service_transport_matrix import _ADDITIONAL, _https_reference
from tests.test_network_fingerprint_matrix import HTTP_PRODUCTS
from tests.test_scan_accuracy import _run_cli, _scan_command
from tests.test_scan_http_proxy import _command


def _certificate(material: dict[str, Path], root: Path, defect: str) -> Path:
    key = serialization.load_pem_private_key(material["server_key"].read_bytes(), password=None)
    ca_key = serialization.load_pem_private_key(material["ca_key"].read_bytes(), password=None)
    assert isinstance(key, rsa.RSAPrivateKey) and isinstance(ca_key, rsa.RSAPrivateKey)
    ca = x509.load_pem_x509_certificate(material["ca_cert"].read_bytes())
    common_name = "other-service.invalid" if defect == "wrong-host" else "localhost"
    names = [common_name] if defect == "wrong-host" else ["localhost", "service.test"]
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject if defect == "self-signed" else ca.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime(2020, 1, 1, tzinfo=UTC) if defect == "expired" else now - timedelta(days=1))
        .not_valid_after(datetime(2021, 1, 1, tzinfo=UTC) if defect == "expired" else now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name) for name in names]), critical=False)
        .sign(key if defect == "self-signed" else ca_key, hashes.SHA256())
    )
    path = root / f"{defect}-server.pem"
    path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    if defect == "expired":
        assert certificate.not_valid_after_utc < now
    return path


@pytest.fixture(scope="module")
def defective_server_certificates(
    mtls_material: dict[str, Path], tmp_path_factory: pytest.TempPathFactory
) -> Mapping[str, Path]:
    # Only immutable identities are shared. Every case still owns its server,
    # proxy, client process and observed request/SNI evidence.
    root = tmp_path_factory.mktemp("defective-server-certificates")
    paths = {defect: _certificate(mtls_material, root, defect) for defect in ("expired", "wrong-host", "self-signed")}
    assert len(set(paths.values())) == len(paths), "each certificate defect needs its own PEM file"
    return MappingProxyType(paths)


@pytest.mark.parametrize("mode", ["direct", "socks5h", "proxychains4"])
@pytest.mark.parametrize("module", (*HTTP_PRODUCTS, *_ADDITIONAL))
@pytest.mark.parametrize("defect", ["expired", "wrong-host", "self-signed"])
def test_invalid_certificate_does_not_hide_permissive_cli_identity(
    tmp_path: Path,
    mtls_material: dict[str, Path],
    defective_server_certificates: Mapping[str, Path],
    mode: str,
    module: str,
    defect: str,
) -> None:
    material = {**mtls_material, "server_cert": defective_server_certificates[defect]}
    with (
        _https_reference(module, material) as (port, requests, _names),
        _command(tmp_path, mode) as (host, prefix, extra, _proxy),
    ):
        report = _run_cli(prefix + _scan_command(f"https://{host}:{port}/", module, extra + ["--timeout", "2"]))
    assert report["checks"] == report["identified"] == 1, json.dumps(report)
    assert requests
    assert not any(auth for _, _, auth in requests)


@pytest.mark.parametrize("defect", ["expired", "wrong-host", "self-signed"])
def test_explicit_transport_trust_still_rejects_bad_certificates(
    mtls_material: dict[str, Path], defective_server_certificates: Mapping[str, Path], defect: str
) -> None:
    material = {**mtls_material, "server_cert": defective_server_certificates[defect]}
    trusted = HttpSessionPool(timeout=2, insecure=False, ca_file=str(material["ca_cert"]))
    permissive = HttpSessionPool(timeout=2, insecure=True)
    try:
        # A valid CA-signed peer proves the strict transport is functional.
        with _https_reference("nexus", mtls_material) as (port, requests, _names):
            good = trusted.request("GET", f"https://localhost:{port}/service/rest/v1/status")
            assert good.status == 200 and good.error is None and len(requests) == 1
        with _https_reference("nexus", material) as (port, requests, _names):
            url = f"https://localhost:{port}/service/rest/v1/status"
            bad = trusted.request("GET", url)
            assert bad.status == 0 and bad.error and not requests
            accepted = permissive.request("GET", url)
            assert accepted.status == 200 and accepted.error is None and len(requests) == 1
    finally:
        trusted.close()
        permissive.close()
