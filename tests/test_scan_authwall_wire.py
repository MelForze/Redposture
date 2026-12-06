"""Independent public identity behind a gate survives mounts, TLS and SOCKS."""

from __future__ import annotations

import ssl
from contextlib import nullcontext

import pytest

from tests.scan_corpus import corpus_peer
from tests.test_proxy_end_to_end import _running
from tests.test_scan_accuracy import _run_cli, _scan_command
from tests.test_scan_authwall_grafana import bootdata_document
from tests.test_scan_authwall_graylog import hello_document
from tests.test_scan_authwall_netbox import status_document
from tests.test_scan_identity_diagnostics_wire import OneTunnelProxy


def routes_for(module):
    return {
        "graylog": {"/api/": (200, hello_document(), {})},
        "netbox": {"/api/status/": (200, status_document(), {"API-Version": "4.5"})},
        "grafana": {"/bootdata": (200, bootdata_document(), {})},
    }[module]


@pytest.mark.parametrize("module", ["graylog", "netbox", "grafana"])
@pytest.mark.parametrize("transport", ["mount", "tls", "single_socks"])
def test_protected_primary_api_keeps_independent_public_identity(mtls_material, module, transport):
    context = None
    if transport == "tls":
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(mtls_material["server_cert"], mtls_material["server_key"])
    proxy = OneTunnelProxy() if transport == "single_socks" else None
    with (
        corpus_peer(
            module, prefix="/vendor", tls_context=context, gate=True, route_overrides=routes_for(module)
        ) as peer,
        _running(proxy) if proxy else nullcontext(),
    ):
        extra = ["--proxy", f"socks5://127.0.0.1:{proxy.server_address[1]}"] if proxy else []
        result = _run_cli(_scan_command(peer.target, module, extra))
        assert result["identified"] == 1, result
        row = next(row for row in result["results"] if row["status"] == "identified")
        assert row["module"] == module and row["auth_required"] is True
        assert all(path.startswith("/vendor/") for _, path, _, _ in peer.requests)
        assert all(method == "GET" for method, _, _, _ in peer.requests)
        assert not any("authorization" in headers or "cookie" in headers for _, _, headers, _ in peer.requests)
        if proxy:
            assert proxy.rejected == 0


@pytest.mark.parametrize("module", ["graylog", "netbox", "grafana"])
def test_generic_version_public_metadata_cannot_confirm_a_gated_product(module):
    overrides = {path: (200, {"version": "99.0.0"}, {}) for path in routes_for(module)}
    with corpus_peer(module, gate=True, route_overrides=overrides) as peer:
        result = _run_cli(_scan_command(peer.target, module))
        assert result["identified"] == 0 and result["unverified"] == 1, result
