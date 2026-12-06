"""Pure result/framing contracts for the opt-in localhost quality runner."""

from __future__ import annotations

import json

import pytest

from tests.scan_scale_catalog import build_scale_manifest


def runner():
    from tests import scan_quality_model

    return scan_quality_model


@pytest.mark.parametrize(
    "profile,status", [("http_404", 404), ("generic_version_json", 200), ("opaque_auth_wall", 401)]
)
def test_negative_profiles_have_complete_http_frames_without_vendor_identity(profile, status):
    response = runner().negative_response(profile)
    head, body = response.split(b"\r\n\r\n", 1)
    assert head.startswith(f"HTTP/1.1 {status} ".encode())
    assert f"Content-Length: {len(body)}\r\n".encode() in head + b"\r\n"
    assert b"Connection: close" in head and isinstance(json.loads(body), dict)
    assert b"Grafana" not in body and b"netbox-version" not in body and b"facility" not in body


def test_ssh_negative_is_a_complete_foreign_banner_not_http_or_a_supported_product():
    response = runner().negative_response("ssh_banner")
    assert response == b"SSH-2.0-OpenSSH_9.9p2 quality-fixture\r\n"


def test_quality_result_preserves_auth_wall_uncertainty_and_exact_identity_errors():
    module = runner()
    manifest = build_scale_manifest(module.PORTS)
    expected = manifest["expected"][0]
    wall = next(row for row in manifest["targets"] if row["profile"] == "opaque_auth_wall")
    row = {
        **expected,
        "status": "identified",
        "auth_required": module.AUTH.get(expected["module"]),
        "version": (module.VERSIONS.get(expected["module"]) or (None,))[0],
    }
    unresolved = {
        "module": "netbox",
        "host": "127.0.0.1",
        "port": wall["port"],
        "status": "unverified",
        "auth_required": None,
        "version": None,
        "reason_kind": "access_denied",
    }
    report = {"results": [row, row, unresolved], "checks": 3, "complete": True}
    result = module.quality_result(manifest, report)
    assert result["found_count"] == 1 and len(result["missing"]) == 125 and not result["extra"]
    assert result["duplicates"] == [((expected["module"], expected["host"], expected["port"]), 2)]
    assert result["unknown_by_profile_module_status"] == [["opaque_auth_wall", "netbox", "unverified", 1]]
    assert result["unknown_reason_counts"] == [["access_denied", "unverified", 1]]


def test_quality_attributes_detect_wrong_boolean_version_and_field_types():
    module = runner()
    manifest = build_scale_manifest(module.PORTS)
    expected = next(row for row in manifest["expected"] if row["module"] == "redis")
    result = module.quality_result(
        manifest,
        {
            "results": [{**expected, "status": "identified", "auth_required": "False", "version": "99.0.0"}],
            "checks": 1,
            "complete": True,
        },
    )
    assert len(result["auth_mismatches"]) == len(result["version_mismatches"]) == len(result["schema_mismatches"]) == 1
    assert not result["extra"], "metadata defects do not change the independent product label"


def test_protocol_or_unknown_identity_does_not_invent_release_or_auth_values():
    module = runner()
    manifest = build_scale_manifest(module.PORTS)
    expected = next(row for row in manifest["expected"] if row["module"] == "docker-registry")
    wall = next(row for row in manifest["targets"] if row["profile"] == "opaque_auth_wall")
    rows = [
        {**expected, "status": "identified", "auth_required": None, "version": "2.0"},
        {
            "module": "netbox",
            "host": "127.0.0.1",
            "port": wall["port"],
            "status": "unverified",
            "auth_required": True,
            "version": None,
        },
    ]
    result = module.quality_result(manifest, {"results": rows, "checks": 2, "complete": True})
    assert len(result["version_mismatches"]) == 1 and result["version_mismatches"][0]["expected"] is None
    assert len(result["schema_mismatches"]) == 1
    assert result["schema_mismatches"][0]["reason"] == "unconfirmed_identity_carries_attributes"


def test_dynamic_range_candidates_preserve_count_and_explicit_ownership():
    module = runner()
    candidates = module.candidate_port_starts()
    assert candidates[0] == 10000 and candidates == tuple(sorted(set(candidates)))
    assert all(1 <= start <= 65536 - 504 for start in candidates)
    assert all(right - left == 504 for left, right in zip(candidates, candidates[1:], strict=False))
    assert module.candidate_port_starts(start_port=61500) == (61500,)


@pytest.mark.parametrize("start", [0, -1, 65033, 65535, True])
def test_explicit_range_never_wraps_or_silently_changes_to_another_occupant(start):
    with pytest.raises(ValueError):
        runner().candidate_port_starts(start_port=start)


def test_dynamic_manifest_keeps_exact_504_by_42_contract_on_the_selected_ports():
    module = runner()
    manifest = build_scale_manifest(tuple(range(61500, 62004)))
    result = module.quality_result(manifest, {"results": [], "checks": 0, "complete": True})
    assert result["expected_count"] == 126 and result["expected_checks"] == 21168
    assert len(result["missing_check_rows"]) == 21168
    assert {port for _product, _host, port in result["missing_check_rows"]} == set(range(61500, 62004))
    assert not any(port in module.PORTS for _product, _host, port in result["missing_check_rows"])
    assert len(manifest["targets"]) == len({row["target"] for row in manifest["targets"]}) == 504


def test_nexus_expected_release_normalization_matches_the_existing_wire_contract():
    from redposture_core.modules.registry.actions import _nexus_status_info
    from tests.test_network_fingerprint_matrix import _http_response

    module = runner()
    head, body = _http_response("nexus", "/service/rest/v1/status").split(b"\r\n\r\n", 1)
    headers = dict(line.decode().split(": ", 1) for line in head.split(b"\r\n")[1:])
    document = json.loads(body)
    assert document["version"] == "3.72.0-04"
    identity = _nexus_status_info(headers, document)
    assert identity is not None and identity["version"] == "3.72.0" and identity["raw_version"] == "3.72.0-04"
    assert module.VERSIONS["nexus"] == ("3.72.0",)
    assert module.VERSION_NOTES["nexus"]["wire_version"] == "3.72.0-04"


def test_proxmox_scan_expectation_does_not_claim_missing_wire_version():
    from tests.test_network_fingerprint_matrix import _http_response

    module = runner()
    _head, body = _http_response("proxmox", "/api2/json/access").split(b"\r\n\r\n", 1)
    assert json.loads(body)["data"]["version"] == "8.2"
    assert "proxmox" in module.ABSENT_VERSIONS and "proxmox" not in module.VERSIONS
    assert module.VERSION_NOTES["proxmox"]["wire_version"] == "8.2"
    assert module.VERSION_NOTES["proxmox"]["scan_version"] is None


def test_harbor_wire_exposes_registry_api_and_vendor_identity_without_adding_expected_alias():
    from tests.test_network_fingerprint_matrix import _http_response

    probe = _http_response("harbor", "/v2/")
    assert b"Docker-Distribution-Api-Version: registry/2.0\r\n" in probe
    assert json.loads(probe.split(b"\r\n\r\n", 1)[1]) == {}
    vendor = _http_response("harbor", "/api/v2.0/systeminfo")
    assert json.loads(vendor.split(b"\r\n\r\n", 1)[1])["harbor_version"] == "v2.11.1"
    manifest = build_scale_manifest(runner().PORTS)
    harbor_ports = {row["port"] for row in manifest["expected"] if row["module"] == "harbor"}
    assert not any(row["module"] == "docker-registry" and row["port"] in harbor_ports for row in manifest["expected"])
