"""A broken or unrelated token URL is not vendor identity or a crash."""

from __future__ import annotations

from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from redposture_core.modules.registry import actions


@pytest.mark.parametrize(
    "realm",
    [
        "https://[",
        "https://issuer.invalid:99999/jwt/auth",
        "https:///jwt/auth",
        "https://user:password@issuer.invalid/jwt/auth",
        "https://issuer.invalid:notaport/jwt/auth",
    ],
)
def test_invalid_or_credential_bearing_realm_does_not_identify_gitlab(realm):
    headers = {"www-authenticate": f'Bearer realm="{realm}",service="container_registry"'}
    assert actions._gitlab_registry_challenge_info(headers) is None


@pytest.mark.parametrize(
    "realm",
    [
        "https://[",
        "https://issuer.invalid:99999/service/token",
        "https:///service/token",
        "https://user:password@issuer.invalid/service/token",
        "https://issuer.invalid:notaport/service/token",
    ],
)
def test_invalid_or_credential_bearing_realm_does_not_identify_harbor(realm):
    headers = {"www-authenticate": f'Bearer realm="{realm}",service="harbor-registry"'}
    assert actions._has_harbor_registry_challenge(headers) is False


@settings(max_examples=500, deadline=None)
@given(st.text(max_size=512))
def test_untrusted_challenge_urls_never_escape_the_product_parsers(realm):
    challenge = f'Bearer realm="{realm}",service="container_registry"'
    info = actions._gitlab_registry_challenge_info({"www-authenticate": challenge})
    assert info is None or isinstance(info, dict)
    result = actions._has_harbor_registry_challenge(
        {"www-authenticate": f'Bearer realm="{realm}",service="harbor-registry"'}
    )
    assert isinstance(result, bool)


@pytest.mark.parametrize("prefix", ["", "/edge/product"])
@pytest.mark.parametrize("scheme", ["http", "https"])
def test_real_vendor_token_paths_survive_reverse_proxy_prefixes(prefix, scheme):
    gitlab = {
        "www-authenticate": f'Bearer realm="{scheme}://issuer.invalid{prefix}/jwt/auth",service="container_registry"'
    }
    harbor = {
        "www-authenticate": f'Bearer realm="{scheme}://issuer.invalid{prefix}/service/token",service="harbor-registry"'
    }
    assert actions._gitlab_registry_challenge_info(gitlab) is not None
    assert actions._has_harbor_registry_challenge(harbor) is True


@pytest.mark.parametrize("product", ["nexus", "docker-registry"])
def test_malformed_optional_challenge_cannot_destroy_independent_product_proof(monkeypatch, product):
    from tests.test_registry_nexus_vendor_fallback import _detect

    headers = {
        "docker-distribution-api-version": "registry/2.0",
        "www-authenticate": 'Bearer realm="https://[",service="container_registry"',
    }
    if product == "nexus":
        headers["server"] = "Nexus/3.72.0-04 (OSS)"
    row, _ = _detect(monkeypatch, product, v2_headers=headers)
    assert row["is_registry"] is True
    assert row.get("is_nexus") is (True if product == "nexus" else False)


@pytest.mark.parametrize("mode", ["direct", "proxychains4"])
@pytest.mark.parametrize("module", ["nexus", "docker-registry"])
@pytest.mark.parametrize("status", [200, 401])
def test_actual_https_malformed_challenge_keeps_independent_wire_identity(
    tmp_path: Path, mtls_material: dict[str, Path], mode: str, module: str, status: int
) -> None:
    from tests.test_https_service_transport_matrix import _https_reference
    from tests.test_scan_accuracy import _run_cli, _scan_command
    from tests.test_scan_http_proxy import _command

    challenge = (status, 'Bearer realm="https://[",service="container_registry"')
    with (
        _https_reference(module, mtls_material, challenge=challenge) as (port, requests, _names),
        _command(tmp_path, mode) as (host, prefix, extra, _proxy),
    ):
        report = _run_cli(prefix + _scan_command(f"https://{host}:{port}/", module, extra + ["--timeout", "2"]))
    assert report["checks"] == report["identified"] == 1, report
    assert len(report["results"]) == 1 and report["results"][0]["module"] == module
    assert requests and not any(auth for _, _, auth in requests)
