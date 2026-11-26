"""Exact public root product flags using existing actual-client wire fixtures.

These read-only loopback cases prove a qualified product observation. They do
not claim that a product flag or the composite status is an access grant.
"""

from __future__ import annotations

import pytest

from tests.test_network_fingerprint_matrix import _detect, _product_server

ROOT_PRODUCTS = (
    "airflow",
    "consul",
    "elastic",
    "etcd",
    "grafana",
    "jenkins",
    "keycloak",
    "kubeapi",
    "nomad",
    "qdrant",
    "rabbitmq",
    "vault",
)


@pytest.mark.parametrize("module", ROOT_PRODUCTS)
def test_actual_root_product_flag_is_separate_from_credential_proof(module: str) -> None:
    with _product_server(module) as (port, requests):
        detected, record = _detect(module, port)
    assert requests
    assert detected is True, record
    assert record[f"is_{module}"] is True
    assert isinstance(record["status"], str) and record["status"]
    assert record["detection_status"] == "confirmed"
    assert record.get("provided_credentials_ok") is not True
    assert not record.get("attempted_credentials")
    assert not any(b"authorization:" in request.lower() for request in requests)


@pytest.mark.parametrize("module", ROOT_PRODUCTS)
def test_actual_root_product_flag_does_not_promote_foreign_product_or_credentials(module: str) -> None:
    # Docker's full, valid API response is a nontrivial foreign body rather
    # than a universal404. Existing _detect preserves actual client/parser,
    # product gate, supplied-credential gate and lifecycle cleanup.
    with _product_server("docker") as (port, requests):
        detected, record = _detect(module, port, verify_foreign=True)
    assert requests
    assert detected is False, record
    assert record.get(f"is_{module}") is not True
    assert record.get("provided_credentials_ok") is not True
    assert not record.get("attempted_credentials")
    assert record["cve_enumeration"]["findings"] == []
    assert record["cve_enumeration"]["reason"] == "service_not_confirmed"
    assert not any(b"authorization:" in request.lower() for request in requests)
