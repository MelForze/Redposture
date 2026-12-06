"""GemFire contracts grounded in the official 10.3.3 Docker product."""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace

import pytest

from redposture_core import vmware_live as live
from redposture_core.clients.http_api import HttpResponse
from redposture_core.vmware_endpoints import ADAPTERS, detect_endpoint, parse_page

VERSION = """Build-Id: runner 3042
Build-Java-Vendor: BellSoft Liberica
Build-Java-Version: 17
Build-Platform: Linux amd64
GemFire-Source-Date: 2026-10-01 19:53:18 -0700
GemFire-Source-Repository: support/10.3
GemFire-Source-Revision: 370b4e810ef1c6d32c4e3047d7f30c0807fae588
GemFire-Version: 10.3.3
Product-Name: Tanzu GemFire
Running on: qa.invalid, aarch64 Linux
"""


def reply(text: str = VERSION) -> HttpResponse:
    return HttpResponse(status=200, body=text.encode(), headers={"content-type": "text/plain"})


def test_native_gemfire_build_report_is_product_evidence() -> None:
    identity = detect_endpoint("gemfire", {"/gemfire/v1/version/full": reply()})
    assert identity is not None
    assert (identity.product, identity.version, identity.build) == ("vmware.tanzu_gemfire", "10.3.3", "runner 3042")


@pytest.mark.parametrize(
    "body",
    [
        "10.3.3",
        "Tanzu GemFire/10.3.3",
        "<html>Tanzu GemFire</html>",
        VERSION.replace("Tanzu GemFire", "Apache Geode"),
        VERSION.replace("GemFire-Version: 10.3.3", "GemFire-Version: unknown"),
        VERSION + "GemFire-Version: 10.3.4\n",
        VERSION.replace("GemFire-Source-Revision: 370b4e810ef1c6d32c4e3047d7f30c0807fae588\n", ""),
        VERSION.replace("370b4e810ef1c6d32c4e3047d7f30c0807fae588", "not-a-source-revision"),
        VERSION.replace("Build-Id: runner 3042\n", ""),
    ],
)
def test_generic_compatible_or_malformed_service_never_confirms_gemfire(body: str) -> None:
    assert detect_endpoint("gemfire", {"/gemfire/v1/version/full": reply(body)}) is None


@pytest.mark.parametrize("change", [{"status": 401}, {"status": 403}, {"truncated": True}, {"error": "timeout"}])
def test_incomplete_or_denied_version_is_not_product_evidence(change) -> None:
    assert detect_endpoint("gemfire", {"/gemfire/v1/version/full": replace(reply(), **change)}) is None


def test_native_region_catalog_keeps_every_region_and_safe_detail_template() -> None:
    source = next(source for source in ADAPTERS["gemfire"].sources if source.path == "/gemfire-api/v1")
    regions = [
        {"name": f"qa-{n}", "type": "REPLICATE", "key-constraint": None, "value-constraint": None} for n in range(251)
    ]
    page = parse_page(source, {"regions": regions})
    assert list(page.items) == regions and page.complete and page.next_query is None
    assert source.detail_path == "/gemfire-api/v1/{name}?limit=ALL"


@pytest.mark.parametrize(
    "value", [{"statusCode": "ERROR", "result": []}, {"statusCode": "OK", "result": {}}, {"result": []}]
)
def test_management_error_is_not_an_empty_success(value) -> None:
    source = next(source for source in ADAPTERS["gemfire"].sources if source.path == "/management/v1/regions")
    with pytest.raises(ValueError):
        parse_page(source, value)


@pytest.mark.parametrize(
    "statuses,credentialed,body,expected,required",
    [
        ([200], False, {"statusCode": "OK", "result": []}, "anonymous", False),
        ([200], True, {"statusCode": "OK", "result": []}, "unknown", False),
        ([401, 200], True, {"statusCode": "OK", "result": []}, "accepted", True),
        ([401, 401], True, None, "rejected", True),
        ([401, 403], True, None, "unknown", True),
        ([401], False, None, "unknown", True),
        ([429], True, None, "unknown", None),
        ([200], True, {"statusCode": "ERROR", "result": []}, "unknown", None),
        ([200], True, {"statusCode": "OK", "result": {}}, "unknown", None),
    ],
)
def test_gemfire_auth_uses_protected_management_read_not_public_version(
    monkeypatch, statuses, credentialed, body, expected, required
) -> None:
    client = SimpleNamespace(sources=[], auth_required=None)
    args = SimpleNamespace(username="cluster" if credentialed else None)
    result = {"vmware_metadata": {}}
    calls = []
    remaining = iter(statuses)

    def read(_client, path, *, headers):
        calls.append((path, headers))
        status = next(remaining)
        return replace(reply(), status=status), body if status == 200 else None

    monkeypatch.setattr(live, "_read_json", read)
    live._gemfire_access(client, args, result, {"Authorization": "Basic fixture"})
    assert result["auth"]["status"] == expected
    assert result["auth"]["auth_required"] is required
    assert calls[0] == ("/management/v1/members", {"Accept": "application/json"})
    if len(calls) == 2:
        assert calls[1][1] == {"Authorization": "Basic fixture"}
    assert len(calls) == len(statuses)
    assert client.sources[0]["read"] == int(
        expected in {"anonymous", "accepted"} or (expected == "unknown" and required is False)
    )


def test_protected_identity_success_is_not_lost_to_management_acl_denial(monkeypatch) -> None:
    client = SimpleNamespace(sources=[], auth_required=None)
    result = {"vmware_metadata": {}, "auth": {"status": "accepted"}}
    replies = iter([401, 403])
    monkeypatch.setattr(live, "_read_json", lambda *_a, **_kw: (replace(reply(), status=next(replies)), None))
    live._gemfire_access(client, SimpleNamespace(username="data"), result, {"Authorization": "Basic fixture"})
    assert result["auth"]["status"] == "accepted"
    assert result["auth"]["auth_required"] is True
    assert client.sources[0]["read"] == 0 and client.sources[0]["denied"]


def test_failed_protected_fingerprint_does_not_claim_credentials_were_never_sent() -> None:
    calls = []

    def request(path, *, headers):
        calls.append(headers)
        return replace(reply(), status=401)

    client = SimpleNamespace(request=request)
    args = SimpleNamespace(product="gemfire", username="cluster", password="wrong", api_token=None, discover=False)
    result = {"vmware_metadata": {}, "auth": {"status": "not_requested"}}
    live._collect_extended(client, args, result)
    assert len(calls) == 2 and "Authorization" not in calls[0] and "Authorization" in calls[1]
    assert result["auth"] == {"status": "unknown", "reason": "product_not_confirmed_after_credential_probe"}
