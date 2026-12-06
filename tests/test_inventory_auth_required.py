"""Anonymous service access and supplied-credential verdicts are separate evidence."""

from __future__ import annotations

import json
from dataclasses import replace
from typing import Any
from urllib.parse import urlsplit

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.inventory_adapters import awx, fleetdm, graylog, ksc, netbox, splunk, veeam, zabbix
from redposture_core.inventory_adapters import veeam_enterprise_manager as em


def response(status: int = 200, body: Any = None, **flags: Any) -> HttpResponse:
    raw = body.encode() if isinstance(body, str) else json.dumps(body if body is not None else {}).encode()
    headers = flags.pop("headers", {})
    return HttpResponse(status=status, headers=headers, body=raw, **flags)


class Pool:
    def __init__(self, replies: list[HttpResponse]) -> None:
        self.replies = list(replies)
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    def request_once(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
        self.calls.append((method, url, kwargs))
        assert self.replies, f"unexpected request: {method} {url}"
        reply = self.replies.pop(0)
        if "body" in kwargs and "api_jsonrpc" in url and reply.status == 200:
            document = reply.json()
            if document.get("jsonrpc") == "2.0":
                document["id"] = json.loads(kwargs["body"])["id"]
                reply = replace(reply, body=json.dumps(document).encode())
        return reply


def rpc(value: Any = None, *, denied: bool = False) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": 1,
        **({"error": {"code": -32602, "message": "Not authorized"}} if denied else {"result": value}),
    }


def awx_metadata() -> list[HttpResponse]:
    return [
        response(body={"description": "AWX REST API", "available_versions": {"v2": "/api/v2/"}}),
        response(body={key: "/api/v2/" + key + "/" for key in awx._API_ROOT_KEYS}),
        response(
            body={
                "version": "24.6.1",
                "ha": False,
                "active_node": "node",
                "install_uuid": "00000000-0000-4000-8000-000000000001",
                "instances": [
                    {
                        "node": "node",
                        "node_type": "hybrid",
                        "capacity": 10,
                        "uuid": "00000000-0000-4000-8000-000000000002",
                        "version": "24.6.1",
                    }
                ],
                "instance_groups": [{"name": "default", "capacity": 10, "instances": ["node"]}],
            }
        ),
    ]


FLEET_VERSION = {"version": "4.70.0", "branch": "version", "revision": "0123456789abcdef"}
NETBOX_ROOT = {"dcim": "/api/dcim/", "ipam": "/api/ipam/", "status": "/api/status/"}
VBR_INFO = {"buildVersion": "13.1.2.57", "platform": "Windows", "vbrId": "b2838e12-c368-4023-8801-a61629788def"}
GRAYLOG_INFO = {"node": {"facility": "graylog-server", "version": "6.1.2"}}
SPLUNK_INFO = {"entry": [{"content": {"_product_type": "enterprise", "_version": "9.4.0"}}]}
KSC_INFO = {
    "PxgRetVal": {
        "KLADMSRV_PRODUCT_NAME": "Kaspersky Security Center",
        "KLADMSRV_PRODUCT_FULL_VERSION": "16.1.0.388",
        "KLADMSRV_SERVER_VERSION_ID": 100,
    }
}
EM_ROOT = """<EnterpriseManager xmlns="http://www.veeam.com/ent/v1.0"><Links>
<Link Rel="Create" Type="LogonSession" Href="https://em.invalid/api/sessionMngr/?v=latest" />
</Links><SupportedVersions><SupportedVersion Name="v1_7" /></SupportedVersions></EnterpriseManager>"""
EM_EMPTY = """<QueryResult xmlns="http://www.veeam.com/ent/v1.0"><Refs />
<PagingInfo PageNum="1" PageSize="1" PagesCount="0" /></QueryResult>"""


@pytest.mark.parametrize("adapter", [awx, fleetdm, graylog, ksc, netbox, splunk, veeam, em, zabbix])
def test_unidentified_origin_does_not_invent_auth_required(adapter: Any) -> None:
    fallback_count = 2 if adapter is graylog else 1 if adapter in (veeam, netbox) else 0
    pool = Pool([response(401)] + [response(404) for _ in range(fallback_count)])
    row = adapter.inspect("https://em.invalid", pool, token=None)
    assert row["status"] == "unverified"
    assert row["auth_required"] is None
    assert "auth_required_evidence" not in row
    assert not pool.replies
    if adapter is graylog:
        assert [urlsplit(url).path for _, url, _ in pool.calls] == ["/api/cluster", "/api/", "/api/system"]
    elif adapter is netbox:
        assert [urlsplit(url).path for _, url, _ in pool.calls] == ["/api/", "/api/status/"]


@pytest.mark.parametrize("status", [401, 403])
def test_awx_public_metadata_and_anonymous_principal_denial_require_auth(status: int) -> None:
    pool = Pool(awx_metadata() + [response(status)] + [response(503) for _ in range(4)])
    row = awx.inspect("https://awx.invalid", pool, token=None)
    assert row["status"] == "identified"
    assert row["auth"] == {"status": "anonymous"}
    assert row["auth_required"] is True
    assert row["auth_required_evidence"]["source"] == "GET /api/v2/me/"
    assert len(pool.calls) == 8


@pytest.mark.parametrize("token", [None, "unverified-token"])
@pytest.mark.parametrize("status", [401, 403])
def test_fleet_public_version_is_not_anonymous_inventory_access(status: int, token: str | None) -> None:
    replies = [response(body=FLEET_VERSION), response(status)]
    if token:
        replies.append(response(403))
    replies.append(response(503))
    row = fleetdm.inspect("https://fleet.invalid", Pool(replies), token=token)
    assert row["status"] == "identified"
    assert row["auth"]["status"] == ("unknown" if token else "anonymous")
    assert row["auth_required"] is True


def test_fleet_public_counts_do_not_accept_supplied_token_and_denial_wins() -> None:
    row = fleetdm.inspect(
        "https://fleet.invalid",
        Pool(
            [
                response(body=FLEET_VERSION),
                response(body={"count": 0}),
                response(403),
            ]
        ),
        token="unverified-token",
    )
    assert row["auth"] == {"status": "unknown"}
    assert row["auth_required"] is True
    assert row["auth_required_evidence"]["source"] == "GET /api/v1/fleet/policies/count"


def test_successful_fleet_login_alone_does_not_prove_auth_required() -> None:
    user = {"id": 1, "email": "reader@example.invalid"}
    pool = Pool(
        [
            response(body=FLEET_VERSION),
            response(body={"user": user, "token": "temporary-token"}),
            response(body={"user": user}),
            response(503),
            response(503),
            response(503),
            response(503),
            response(body={"user": user, "available_teams": []}),
            response(),
        ]
    )
    row = fleetdm.inspect("https://fleet.invalid", pool, token=None, username=user["email"], password="fixture")
    assert row["auth"]["status"] == "accepted"
    assert row["auth_required"] is None
    assert len(pool.calls) == 9


def test_awx_anonymous_principal_is_operational_evidence_without_accepting_token() -> None:
    principal = {"id": 1, "username": "public-principal"}
    row = awx.inspect(
        "https://awx.invalid",
        Pool(awx_metadata() + [response(body=principal), response(body=principal)]),
        token="unverified-token",
    )
    assert row["auth"] == {"status": "unknown"}
    assert row["auth_required"] is False


@pytest.mark.parametrize("adapter,metadata", [(ksc, KSC_INFO), (graylog, GRAYLOG_INFO)])
@pytest.mark.parametrize("token", [None, "unverified-token"])
def test_public_metadata_only_leaves_service_auth_inconclusive(adapter: Any, metadata: Any, token: str | None) -> None:
    replies = [response(body=metadata)] * (2 if token else 1)
    if adapter is ksc and token:
        replies += [response(body={}), response(body={})]
    row = adapter.inspect("https://host.invalid", Pool(replies), token=token)
    assert row["status"] == "identified"
    assert row["auth"]["status"] == ("unknown" if token else "anonymous")
    assert row["auth_required"] is None


@pytest.mark.parametrize("adapter,metadata", [(ksc, KSC_INFO), (graylog, GRAYLOG_INFO), (veeam, VBR_INFO)])
@pytest.mark.parametrize("status", [401, 403])
def test_typed_authenticated_identity_binds_anonymous_denial(adapter: Any, metadata: Any, status: int) -> None:
    replies = (
        [response(body=metadata), response(status)]
        if adapter is graylog
        else [response(status), response(body=metadata)]
    )
    if adapter is veeam:
        replies += [response(503), response(503)]
    row = adapter.inspect("https://host.invalid", Pool(replies), token="valid-token")
    assert row["auth"]["status"] == "accepted"
    assert row["auth_required"] is True


@pytest.mark.parametrize("status", [401, 403])
def test_netbox_public_root_does_not_hide_inventory_denial(status: int) -> None:
    row = netbox.inspect(
        "https://netbox.invalid",
        Pool(
            [
                response(body=NETBOX_ROOT, headers={"API-Version": "4.5"}),
                response(body={"netbox-version": "4.5.3"}),
                response(status),
                response(body={"count": 0, "results": []}),
                response(503),
            ]
        ),
        token=None,
    )
    assert row["auth"] == {"status": "anonymous"}
    assert row["auth_required"] is True


def test_netbox_public_count_does_not_accept_supplied_token() -> None:
    row = netbox.inspect(
        "https://netbox.invalid",
        Pool(
            [
                response(body=NETBOX_ROOT, headers={"API-Version": "4.5"}),
                response(body={"netbox-version": "4.5.3"}),
                response(body={"count": 0, "results": []}),
                response(503),
                response(503),
            ]
        ),
        token="unverified-token",
    )
    assert row["auth"] == {"status": "unknown"}
    assert row["auth_required"] is False


@pytest.mark.parametrize("token", [None, "unverified-token"])
def test_enterprise_manager_public_inventory_is_independent_of_supplied_session(token: str | None) -> None:
    pool = Pool([response(body=EM_ROOT), response(body=EM_EMPTY)])
    row = em.inspect("https://em.invalid", pool, token=token)
    assert row["auth_required"] is False
    assert row["auth"]["status"] == ("unknown" if token else "anonymous")
    assert len(pool.calls) == 2


@pytest.mark.parametrize("status", [401, 403])
def test_enterprise_manager_anonymous_denial_is_not_anonymous_access(status: int) -> None:
    row = em.inspect("https://em.invalid", Pool([response(body=EM_ROOT), response(status)]), token=None)
    assert row["auth"] == {"status": "anonymous"}
    assert row["auth_required"] is True


@pytest.mark.parametrize("token", [None, "unverified-token"])
def test_zabbix_public_operational_count_does_not_verify_a_supplied_token(token: str | None) -> None:
    row = zabbix.inspect(
        "https://zabbix.invalid",
        Pool(
            [
                response(body=rpc("7.4.2")),
                response(body=rpc("0")),
                response(body=rpc("0")),
                response(body=rpc("0")),
            ]
        ),
        token=token,
    )
    assert row["auth_required"] is False
    assert row["auth"]["status"] == ("unknown" if token else "anonymous")


def test_zabbix_vendor_auth_denial_requires_auth_even_without_credentials() -> None:
    row = zabbix.inspect(
        "https://zabbix.invalid",
        Pool(
            [
                response(body=rpc("7.4.2")),
                response(body=rpc(denied=True)),
                response(body=rpc(denied=True)),
                response(body=rpc(denied=True)),
            ]
        ),
        token=None,
    )
    assert row["auth"] == {"status": "anonymous"}
    assert row["auth_required"] is True


def test_vbr_public_metadata_requires_an_operational_read_for_false() -> None:
    row = veeam.inspect(
        "https://vbr.invalid",
        Pool(
            [
                response(body=VBR_INFO),
                response(503),
                response(503),
            ]
        ),
        token=None,
    )
    assert row["status"] == "identified"
    assert row["auth_required"] is None
    row = veeam.inspect(
        "https://vbr.invalid",
        Pool(
            [
                response(body=VBR_INFO),
                response(body={"pagination": {"total": 0, "count": 0}, "data": []}),
                response(503),
            ]
        ),
        token=None,
    )
    assert row["auth_required"] is False


@pytest.mark.parametrize("status,expected", [(200, False), (401, True), (403, True), (503, None)])
def test_splunk_public_server_info_requires_operational_index_evidence(status: int, expected: bool | None) -> None:
    row = splunk.inspect(
        "https://splunk.invalid",
        Pool(
            [
                response(body=SPLUNK_INFO),
                response(status, {"entry": [], "paging": {"total": 0, "perPage": 1, "offset": 0}}),
            ]
        ),
        token=None,
    )
    assert row["auth"] == {"status": "anonymous"}
    assert row["auth_required"] is expected


def test_splunk_web_without_probe_stays_unknown() -> None:
    pool = Pool([])
    row = splunk.inspect("https://splunk.invalid", pool, token=None, surface="web")
    assert row["auth_required"] is None
    assert pool.calls == []


@pytest.mark.parametrize(
    "flags", [{"error": "transport_error"}, {"truncated": True}, {"redirect_history": ("https://proxy.invalid/",)}]
)
@pytest.mark.parametrize("status", [401, 403])
def test_faulted_anonymous_denials_do_not_prove_auth_required(flags: dict[str, Any], status: int) -> None:
    row = em.inspect(
        "https://em.invalid",
        Pool(
            [
                response(body=EM_ROOT),
                response(status, **flags),
            ]
        ),
        token=None,
    )
    assert row["status"] == "identified"
    assert row["auth_required"] is None


def test_source_scope_evidence_does_not_claim_servicewide_unauthenticated_access() -> None:
    row = fleetdm.inspect(
        "https://fleet.invalid",
        Pool(
            [
                response(body=FLEET_VERSION),
                response(body={"count": 0}),
                response(503),
            ]
        ),
        token=None,
    )
    assert row["auth_required"] is False
    assert row["auth_required_evidence"] == {
        "source": "GET /api/v1/fleet/hosts/count",
        "reason": "anonymous_operational_read",
    }
