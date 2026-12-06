"""All 42 selected modules have independent wire-positive and negative labels."""

from __future__ import annotations

import json
import ssl
from contextlib import nullcontext
from pathlib import Path
from typing import Any

import pytest

from redposture_core.stage_scan import SCAN_MODULES
from tests.scan_corpus import ALL_PRODUCTS, API_PRODUCTS, HTTP_ALL, corpus_peer
from tests.test_network_fingerprint_matrix import NATIVE_PRODUCTS
from tests.test_proxy_end_to_end import _running
from tests.test_scan_accuracy import _run_cli, _scan_command
from tests.test_scan_identity_diagnostics_wire import OneTunnelProxy


def test_corpus_exactly_covers_every_scan_module():
    assert len(ALL_PRODUCTS) == len(set(ALL_PRODUCTS)) == 42
    assert set(ALL_PRODUCTS) == set(SCAN_MODULES)
    manifest = json.loads((Path(__file__).parent / "fixtures/scan_corpus/catalog.json").read_text())
    assert {row["module"] for row in manifest["products"]} == set(ALL_PRODUCTS)


@pytest.mark.parametrize("module", ALL_PRODUCTS)
@pytest.mark.parametrize("transport", ("direct", "socks"))
def test_every_module_positive_through_real_wire(tmp_path, module, transport):
    proxy = OneTunnelProxy() if transport == "socks" else None
    with corpus_peer(module) as peer, _running(proxy) if proxy else nullcontext():
        extra = []
        settings = (
            {"protocol": "tcp", "service": "FREEPDB1"}
            if module == "oracle"
            else {"plaintext": True}
            if module == "grpc"
            else {}
        )
        if settings:
            config = tmp_path / "config.json"
            config.write_text(json.dumps({module: settings}))
            extra += ["--module-config", str(config)]
        if proxy:
            extra += ["--proxy", f"socks5://127.0.0.1:{proxy.server_address[1]}"]
        result = _run_cli(_scan_command(peer.target, module, extra))
        roots = [r for r in result["results"] if r.get("check_kind") != "complementary"]
        assert result["checks"] == 1 and len(roots) == 1 and roots[0]["status"] == "identified", result
        assert peer.requests
        if proxy:
            assert proxy.rejected == 0 and proxy.requested_hosts
            assert all(x == ("127.0.0.1", peer.port) for x in proxy.requested_hosts)


@pytest.mark.parametrize("module", HTTP_ALL)
@pytest.mark.parametrize("variant", ("mount", "tls"))
def test_http_products_keep_identity_at_mount_and_tls(tmp_path, mtls_material, module, variant):
    context = None
    if variant == "tls":
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(mtls_material["server_cert"], mtls_material["server_key"])
    with corpus_peer(module, prefix="/selected" if variant == "mount" else "", tls_context=context) as peer:
        result = _run_cli(_scan_command(peer.target, module))
        assert result["identified"] == 1, result
        assert peer.requests
        if variant == "mount":
            assert all(path.startswith("/selected/") for _, path, _, _ in peer.requests)


@pytest.mark.parametrize("module", API_PRODUCTS)
@pytest.mark.parametrize("newer", (False, True))
def test_api_version_documents_and_opaque_gates_remain_distinct(module, newer):
    with corpus_peer(module, newer=newer) as peer:
        result = _run_cli(_scan_command(peer.target, module))
        assert result["identified"] == 1, result
        expected = {
            "zabbix": ("7.0.32", "7.4.2"),
            "veeam": ("13.0.1.180", "13.1.2.57"),
            "ksc": ("16.1.0.388", "17.0.0.3992"),
            "awx": ("24.6.0", "24.6.1"),
            "splunk": ("9.1.2", "9.2.2"),
            "graylog": ("6.0.1", "6.1.2"),
            "netbox": ("4.4.0", "4.5.3"),
            "fleetdm": ("4.69.0", "4.70.0"),
            "vmware": ("8.0.2", "8.0.3"),
            "wazuh": ("4.13.0", "4.14.0"),
        }[module][int(newer)]
        assert result["results"][0]["version"] == expected, result
    with corpus_peer(module, gate=True) as peer:
        result = _run_cli(_scan_command(peer.target, module))
        assert result["identified"] == 0 and result["unverified"] == 1, result


@pytest.mark.parametrize("module", NATIVE_PRODUCTS)
@pytest.mark.parametrize("proxied", [False, True])
def test_native_products_tls(tmp_path, mtls_material, module, proxied):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(mtls_material["server_cert"], mtls_material["server_key"])
    context.set_alpn_protocols(["h2", "http/1.1"])
    settings: dict[str, Any]
    if module == "postgres":
        settings = {"sslmode": "verify-ca", "ssl_ca": str(mtls_material["ca_cert"])}
    elif module in {"zookeeper", "keeper"}:
        settings = {"ca_file": str(mtls_material["ca_cert"])}
    elif module == "oracle":
        settings = {"protocol": "tcps", "service": "FREEPDB1"}
    else:
        settings = {"tls": True, "tls_ca": str(mtls_material["ca_cert"])}
    proxy = OneTunnelProxy() if proxied else None
    with corpus_peer(module, tls_context=context) as peer, _running(proxy) if proxy else nullcontext():
        config = tmp_path / "tls.json"
        config.write_text(json.dumps({module: settings}))
        extra = ["--module-config", str(config)]
        if proxy:
            extra += ["--proxy", f"socks5://127.0.0.1:{proxy.server_address[1]}"]
        result = _run_cli(_scan_command(peer.target.replace("127.0.0.1", "localhost"), module, extra))
        assert result["identified"] == 1, result
        if proxy:
            assert proxy.rejected == 0


@pytest.mark.parametrize("module", ALL_PRODUCTS)
def test_generic_version_document_never_identifies_another_product(module):
    with corpus_peer("zabbix", negative=True) as peer:
        result = _run_cli(_scan_command(peer.target, module))
        assert result["checks"] == 1 and result["identified"] == 0, result


@pytest.mark.parametrize("module", API_PRODUCTS)
def test_all_detectors_do_not_invent_another_product_on_api_peers(module):
    with corpus_peer(module) as peer:
        result = _run_cli(_scan_command(peer.target, "all"))
        found = [r["module"] for r in result["results"] if r["status"] == "identified"]
        assert result["checks"] == 42 and found == [module], result


@pytest.mark.parametrize("module", tuple(m for m in ALL_PRODUCTS if m not in API_PRODUCTS))
def test_missing_legacy_product_to_new_api_detector_pairs_are_negative(module):
    # Existing contracts cover legacy32×legacy32 and new10×all42. These are
    # exactly the missing legacy32×new10=320 pairs, not 1764 new cases.
    with corpus_peer(module, realistic_foreign=True) as peer:
        result = _run_cli(_scan_command(peer.target, ",".join(API_PRODUCTS)))
        assert result["checks"] == 10 and result["identified"] == 0, result
        roots = [row for row in result["results"] if row.get("check_kind") != "complementary"]
        assert len(roots) == 10 and {row["module"] for row in roots} == set(API_PRODUCTS), result
        assert all(row["host"] == "127.0.0.1" and row["port"] == peer.port for row in roots), result
        assert all(row["status"] != "identified" for row in roots), result


def test_cross_product_manifest_accounts_for_the_exact_previously_missing_block():
    manifest = json.loads((Path(__file__).parent / "fixtures/scan_corpus/catalog.json").read_text())
    matrix = manifest["cross_product_matrix"]
    assert matrix["total_pairs"] == len(ALL_PRODUCTS) ** 2 == 1764
    assert matrix["existing_legacy_pairs"] == 32 * 32
    assert matrix["existing_new_product_pairs"] == 10 * 42
    assert matrix["added_legacy_to_new_pairs"] == 32 * 10
    assert (
        sum(matrix[key] for key in ("existing_legacy_pairs", "existing_new_product_pairs", "added_legacy_to_new_pairs"))
        == 1764
    )


@pytest.mark.parametrize("module", ["postgres", "redis", "grafana", "netbox"])
@pytest.mark.parametrize("proxied", [False, True])
def test_delayed_fragmented_replies_keep_exact_identity(module, proxied):
    proxy = OneTunnelProxy() if proxied else None
    with (
        corpus_peer(module, response_delay=0.005, fragment_bytes=31, fragment_pause=0.0002) as peer,
        _running(proxy) if proxy else nullcontext(),
    ):
        extra = ["--proxy", f"socks5://127.0.0.1:{proxy.server_address[1]}"] if proxy else []
        result = _run_cli(_scan_command(peer.target, module, extra))
        assert result["identified"] == 1, result
        assert [row["module"] for row in result["results"] if row["status"] == "identified"] == [module]
        if proxy:
            assert proxy.rejected == 0


def test_all_42_scale_labels_are_independent_deterministic_and_spread_across_three_regions():
    from collections import Counter

    from tests.scan_scale_catalog import scale_product_assignments

    ports = tuple(range(10000, 60000))
    labels = scale_product_assignments(ports)
    assert labels == scale_product_assignments(tuple(reversed(ports)))
    assert len(labels) == 126 and Counter(labels.values()) == {module: 3 for module in ALL_PRODUCTS}
    for replica in range(3):
        low, high = 10000 + replica * 50000 // 3, 10000 + (replica + 1) * 50000 // 3
        assert {module for port, module in labels.items() if low <= port < high} == set(ALL_PRODUCTS)


@pytest.mark.parametrize(
    "ports,replicas", [([0] * 126, 3), (list(range(126)), 3), (list(range(1, 43)), 0), (list(range(1, 43)), 2)]
)
def test_invalid_scale_layout_is_rejected_without_opening_any_socket(ports, replicas):
    from tests.scan_scale_catalog import scale_product_assignments

    with pytest.raises(ValueError):
        scale_product_assignments(ports, replicas=replicas)


def test_manageable_all42_manifest_preserves_every_product_and_independent_negative_labels():
    from collections import Counter

    from tests.scan_scale_catalog import NEGATIVE_PROFILES, build_scale_manifest

    manifest = build_scale_manifest(tuple(range(10000, 10504)))
    assert manifest["target_count"] == 504 and manifest["logical_checks"] == 21168
    assert manifest["expected_count"] == 126 and manifest["run_status"] == "not_run"
    assert Counter(row["module"] for row in manifest["expected"]) == {module: 3 for module in ALL_PRODUCTS}
    negatives = [row for row in manifest["targets"] if row["product"] is None]
    assert len(negatives) == 378 and {row["profile"] for row in negatives} == set(NEGATIVE_PROFILES)
    assert all(row["expectation"] == "must_not_identify" for row in negatives)
    assert len({row["target"] for row in manifest["targets"]}) == 504
    assert manifest["module_config"]["oracle"]["protocol"] == "tcp"
    assert manifest["module_config"]["grpc"]["plaintext"] is True
