"""Foreign protocols and a one-tunnel SOCKS gate never suppress real identities."""

from __future__ import annotations

import threading
from contextlib import nullcontext

import pytest

from tests.test_network_fingerprint_matrix import _product_server
from tests.test_proxy_end_to_end import _running, _TunnelProxy
from tests.test_scan_accuracy import _run_cli, _scan_command


class OneTunnelProxy(_TunnelProxy):
    def __init__(self):
        super().__init__("socks5h")
        self.admission = threading.Semaphore(1)
        self.rejected = 0

    def process_request_thread(self, request, client_address):
        if not self.admission.acquire(timeout=0.1):
            self.rejected += 1
            self.shutdown_request(request)
            return
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.admission.release()


@pytest.mark.parametrize("product", ("redis", "grafana", "qdrant", "clickhouse", "proxmox"))
@pytest.mark.parametrize("proxied", (False, True))
def test_real_identity_survives_foreign_probes_and_limited_socks(product, proxied):
    proxy = OneTunnelProxy() if proxied else None
    with _product_server(product) as (port, requests), _running(proxy) if proxy else nullcontext():
        modules = ",".join(dict.fromkeys((product, "clickhouse", "proxmox")))
        extra = ["--proxy", f"socks5://127.0.0.1:{proxy.server_address[1]}"] if proxy else []
        report = _run_cli(_scan_command(f"127.0.0.1:{port}", modules, extra))
        assert report["checks"] == len(modules.split(","))
        found = [row["module"] for row in report["results"] if row["status"] == "identified"]
        assert found == [product], report
        assert requests
        if proxy:
            assert proxy.rejected == 0
            assert proxy.requested_hosts
            assert all(target == ("127.0.0.1", port) for target in proxy.requested_hosts)
