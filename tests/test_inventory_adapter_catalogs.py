from __future__ import annotations

import hashlib
import json
from types import SimpleNamespace
from typing import Any

from redposture_core.clients.http_api import HttpResponse
from redposture_core.inventory_adapters import veeam, zabbix
from redposture_core.inventory_adapters import veeam_enterprise_manager as em


class _StreamPool:
    timeout = 5.0

    def __init__(self, replies: list[dict[str, Any]]) -> None:
        self.replies = iter(replies)
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    def request_once(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
        self.calls.append((method, url, kwargs))
        payload = next(self.replies)
        if payload.get("jsonrpc") == "2.0" and "id" in payload:
            payload = {**payload, "id": json.loads(kwargs["body"])["id"]}
        return HttpResponse(status=200, body=json.dumps(payload).encode(), headers={"content-type": "application/json"})

    def request_stream(self, method: str, url: str, *, on_response: Any, on_chunk: Any, **kwargs: Any) -> Any:
        self.calls.append((method, url, kwargs))
        payload = next(self.replies)
        body = json.dumps(payload).encode()
        on_response(200, {"content-type": "application/json"})
        on_chunk(body)
        return SimpleNamespace(status=200, error=None, truncated=False)


def _rpc(result: Any, request_id: int = 1) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "result": result, "id": request_id}


def test_zabbix_show_inventory_streams_safe_fields_without_secret_discovery() -> None:
    pool = _StreamPool(
        [
            _rpc("7.0.32"),
            _rpc("1"),
            _rpc("1"),
            _rpc("1"),
            _rpc([{"hostid": "1", "host": "server", "name": "Fixture server", "status": "0"}], 101),
            _rpc([{"templateid": "1", "host": "Template A", "name": "Fixture template"}], 102),
            _rpc([{"groupid": "1", "name": "Fixture group"}], 103),
        ]
    )

    result = zabbix.inspect("https://zabbix.invalid", pool, token=None, show_inventory=True)

    assert result["objects"] == {
        "hosts": [{"id": "1", "host": "server", "name": "Fixture server", "status": "0"}],
        "templates": [{"id": "1", "host": "Template A", "name": "Fixture template"}],
        "hostgroups": [{"id": "1", "name": "Fixture group"}],
    }
    assert result["object_inventory"]["status"] == "complete"
    assert "content_discovery" not in result
    requests = [json.loads(call[2]["body"]) for call in pool.calls if call[0] == "POST"]
    assert [request["method"] for request in requests[4:]] == ["host.get", "template.get", "hostgroup.get"]
    assert all("Authorization" not in call[2].get("headers", {}) for call in pool.calls)


def test_zabbix_discovery_adds_macros_only_under_explicit_discover() -> None:
    pool = _StreamPool(
        [
            _rpc("7.0.32"),
            _rpc("1"),
            _rpc("1"),
            _rpc("1"),
            _rpc(
                [
                    {
                        "hostid": "1",
                        "host": "server",
                        "name": "Server",
                        "status": "0",
                        "macros": [{"macro": "{$API_KEY}", "value": "fixture-value-for-scanner", "type": "0"}],
                    }
                ],
                101,
            ),
            _rpc([{"templateid": "1", "host": "Template A", "name": "Template A", "macros": []}], 102),
            _rpc([{"groupid": "1", "name": "Fixture group"}], 103),
        ]
    )

    result = zabbix.inspect("https://zabbix.invalid", pool, token=None, discover=True, discover_time=30)

    assert result["content_discovery"]["status"] == "complete"
    requests = [json.loads(call[2]["body"]) for call in pool.calls if call[0] == "POST"]
    catalog_requests = requests[4:]
    assert all(request["params"].get("selectMacros") == ["macro", "value", "type"] for request in catalog_requests[:2])
    assert "selectMacros" not in catalog_requests[2]["params"]
    source_scopes = {row["id"]: row["scope"] for row in result["content_discovery"]["sources"]}
    assert source_scopes["zabbix.zabbix_host_catalog"] == "/api_jsonrpc.php#host.get"
    assert source_scopes["zabbix.zabbix_template_catalog"] == "/api_jsonrpc.php#template.get"


def test_zabbix_discovery_binds_macro_name_to_only_cleartext_macro_values() -> None:
    pool = _StreamPool(
        [
            _rpc("7.0.32"),
            _rpc("1"),
            _rpc("1"),
            _rpc("0"),
            _rpc(
                [
                    {
                        "hostid": "42",
                        "host": "fixture",
                        "name": "Fixture host",
                        "status": "0",
                        "macros": [
                            {"macro": "{$DB_PASSWORD}", "value": "p@ss", "type": "0"},
                            {"macro": "{$SITE_LABEL}", "value": "p@ss", "type": "0"},
                            {"macro": "{$MASKED_PASSWORD}", "value": "********", "type": "1"},
                            {"macro": "{$VAULT_PASSWORD}", "value": "vault://fixture/secret", "type": "2"},
                        ],
                    }
                ],
                101,
            ),
            _rpc([{"templateid": "43", "host": "Fixture template", "name": "Fixture template", "macros": []}], 102),
            _rpc([], 103),
        ]
    )

    result = zabbix.inspect("https://zabbix.invalid", pool, token=None, discover=True, discover_time=30)

    findings = result["content_discovery"]["findings"]
    assert len(findings) == 1
    finding = findings[0]
    assert finding["type"] == "password"
    assert finding["value"] == "p@ss"
    assert finding["fingerprint"] == hashlib.sha256(b"p@ss").hexdigest()
    assert finding["object_path"] == "$./api_jsonrpc.php#host.get/result/hostid=42/macros/0/value"
    assert finding["source"] == "anonymous"
    assert any(
        row["id"] == "zabbix.zabbix_host_catalog" and row["scope"] == "/api_jsonrpc.php#host.get"
        for row in result["content_discovery"]["sources"]
    )
    assert "vault://fixture/secret" not in json.dumps(result, default=str)


def test_zabbix_denied_catalog_is_not_reported_as_empty_inventory() -> None:
    pool = _StreamPool(
        [
            _rpc("7.0.32"),
            _rpc("1"),
            _rpc("0"),
            _rpc("0"),
            {"jsonrpc": "2.0", "error": {"code": -32500, "data": 'No permissions to call "host.get".'}, "id": 101},
            _rpc([], 102),
            _rpc([], 103),
        ]
    )

    result = zabbix.inspect("https://zabbix.invalid", pool, token=None, show_inventory=True)

    assert "hosts" not in result["objects"]
    assert result["sources"]["zabbix_host_catalog"] == "denied"
    assert result["object_inventory"]["status"] == "partial"


class _VBRPool(_StreamPool):
    def request_once(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
        self.calls.append((method, url, kwargs))
        return HttpResponse(
            status=200,
            body=json.dumps(next(self.replies)).encode(),
            headers={"content-type": "application/json"},
        )


def test_vbr_show_inventory_walks_skip_limit_pages_and_keeps_safe_fields() -> None:
    server = {
        "vbrId": "b2838e12-c368-4023-8801-a61629788def",
        "platform": "Windows",
        "buildVersion": "13.1.2.57",
    }
    repos = [{"id": f"repo-{index}", "name": f"Repository {index}", "type": "LinuxLocal"} for index in range(101)]
    repos[0]["secret"] = "must-not-display"
    pool = _VBRPool(
        [
            server,
            {"pagination": {"total": 101, "count": 1}, "data": [{}]},
            {"pagination": {"total": 0, "count": 0}, "data": []},
            {"pagination": {"total": 101, "count": 50, "skip": 0, "limit": 50}, "data": repos[:50]},
            {"pagination": {"total": 101, "count": 50, "skip": 50, "limit": 50}, "data": repos[50:100]},
            {"pagination": {"total": 101, "count": 1, "skip": 100, "limit": 50}, "data": [repos[100]]},
            {"pagination": {"total": 0, "count": 0, "skip": 0, "limit": 100}, "data": []},
        ]
    )

    result = veeam.inspect("https://vbr.invalid", pool, token=None, show_inventory=True)

    repositories = result["objects"]["repositories"]
    assert len(repositories) == 101
    assert repositories[0] == {"id": "repo-0", "name": "Repository 0", "type": "LinuxLocal"}
    assert repositories[-1] == {"id": "repo-100", "name": "Repository 100", "type": "LinuxLocal"}
    assert result["objects"]["backups"] == []
    assert result["object_inventory"]["status"] == "complete"
    assert "content_discovery" not in result
    assert any("skip=50" in call[1] for call in pool.calls)
    assert any("skip=100" in call[1] for call in pool.calls)
    assert "must-not-display" not in repr(result)


def test_vbr_changed_later_page_total_preserves_records_but_marks_incomplete() -> None:
    server = {
        "vbrId": "b2838e12-c368-4023-8801-a61629788def",
        "platform": "Windows",
        "buildVersion": "13.1.2.57",
    }
    pool = _VBRPool(
        [
            server,
            {"pagination": {"total": 101, "count": 1}, "data": [{}]},
            {"pagination": {"total": 0, "count": 0}, "data": []},
            {
                "pagination": {"total": 101, "count": 100, "skip": 0, "limit": 100},
                "data": [{"id": f"repo-{index}", "name": f"Repository {index}"} for index in range(100)],
            },
            {
                "pagination": {"total": 102, "count": 2, "skip": 100, "limit": 100},
                "data": [
                    {"id": "repo-100", "name": "Repository 100"},
                    {"id": "repo-101", "name": "Repository 101"},
                ],
            },
            {"pagination": {"total": 0, "count": 0, "skip": 0, "limit": 100}, "data": []},
        ]
    )

    result = veeam.inspect("https://vbr.invalid", pool, token=None, show_inventory=True)

    assert len(result["objects"]["repositories"]) == 100
    assert result["sources"]["veeam_repositories_catalog"] == "unknown"
    assert result["object_inventory"]["status"] == "partial"
    manifest = {row["id"]: row for row in result["object_inventory"]["sources"]}
    assert manifest["veeam.veeam_repositories_catalog"]["complete"] is False


class _EMPool:
    def __init__(self, responses: list[HttpResponse]) -> None:
        self.responses = iter(responses)
        self.calls: list[tuple[str, str, dict[str, str]]] = []

    def request_once(self, method: str, url: str, *, headers: dict[str, str], **_kwargs: Any) -> HttpResponse:
        self.calls.append((method, url, headers))
        return next(self.responses)

    def request_stream(
        self, method: str, url: str, *, headers: dict[str, str], on_response: Any, on_chunk: Any, **_kwargs: Any
    ) -> Any:
        self.calls.append((method, url, headers))
        response = next(self.responses)
        on_response(response.status, response.headers)
        for offset in range(0, len(response.body), 7):
            on_chunk(response.body[offset : offset + 7])
        return SimpleNamespace(status=response.status, error=response.error, truncated=response.truncated)


def _em_response(status: int, body: str) -> HttpResponse:
    return HttpResponse(status=status, body=body.encode(), headers={"content-type": "application/xml"})


def test_enterprise_manager_show_inventory_validates_xml_pages_and_discards_links() -> None:
    root = """<EnterpriseManager xmlns="http://www.veeam.com/ent/v1.0">
      <Links><Link Rel="Create" Type="LogonSession" Href="https://em.invalid/api/sessionMngr/?v=latest" /></Links>
      <SupportedVersions><SupportedVersion Name="v1_7"><Links>
        <Link Rel="Create" Type="LogonSession" Href="https://em.invalid/api/sessionMngr/?v=v1_7" />
      </Links></SupportedVersion></SupportedVersions></EnterpriseManager>"""

    def page(page_number: int, refs_count: int) -> str:
        refs = "".join(
            f'<Ref Type="BackupServerReference" Href="https://em.invalid/api/backupServers/{index}" '
            f'Name="Backup {index}" UID="urn:veeam:BackupServer:{index}" />'
            for index in range(page_number, page_number + refs_count)
        )
        return (
            '<QueryResult xmlns="http://www.veeam.com/ent/v1.0"><Refs>'
            + refs
            + f'</Refs><PagingInfo PageNum="{page_number}" PageSize="1" PagesCount="2" /></QueryResult>'
        )

    pool = _EMPool(
        [
            _em_response(200, root),
            _em_response(200, page(1, 1)),
            _em_response(200, page(1, 1)),
            _em_response(200, page(2, 1)),
        ]
    )

    result = em.inspect("https://em.invalid", pool, token=None, show_inventory=True)

    assert result["objects"] == {
        "backup_servers": [
            {"type": "BackupServerReference", "name": "Backup 1", "uid": "urn:veeam:BackupServer:1"},
            {"type": "BackupServerReference", "name": "Backup 2", "uid": "urn:veeam:BackupServer:2"},
        ]
    }
    assert result["object_inventory"]["status"] == "complete"
    assert "content_discovery" not in result
    assert all("Href" not in repr(item) for item in result["objects"]["backup_servers"])


def test_enterprise_manager_invalid_catalog_page_count_does_not_emit_zero_objects() -> None:
    root = """<EnterpriseManager xmlns="http://www.veeam.com/ent/v1.0">
      <Links><Link Rel="Create" Type="LogonSession" Href="https://em.invalid/api/sessionMngr/?v=latest" /></Links>
      <SupportedVersions><SupportedVersion Name="v1_7"><Links>
        <Link Rel="Create" Type="LogonSession" Href="https://em.invalid/api/sessionMngr/?v=v1_7" />
      </Links></SupportedVersion></SupportedVersions></EnterpriseManager>"""
    first_page = (
        '<QueryResult xmlns="http://www.veeam.com/ent/v1.0"><Refs><Ref Type="BackupServerReference" '
        'Name="Backup 1" UID="urn:veeam:BackupServer:1" /></Refs>'
        '<PagingInfo PageNum="1" PageSize="1" PagesCount="1" /></QueryResult>'
    )
    inconsistent_page = first_page.replace('PageSize="1"', 'PageSize="25"').replace('PagesCount="1"', 'PagesCount="2"')
    pool = _EMPool(
        [
            _em_response(200, root),
            _em_response(200, first_page),
            _em_response(200, inconsistent_page),
        ]
    )

    result = em.inspect("https://em.invalid", pool, token=None, show_inventory=True)

    assert result["objects"] == {}
    assert result["sources"]["veeam_enterprise_manager_backup_server_catalog"] == "unknown"
    assert result["object_inventory"]["status"] == "partial"


def test_enterprise_manager_later_denial_preserves_validated_refs_and_incomplete_manifest() -> None:
    root = """<EnterpriseManager xmlns="http://www.veeam.com/ent/v1.0">
      <Links><Link Rel="Create" Type="LogonSession" Href="https://em.invalid/api/sessionMngr/?v=latest" /></Links>
      <SupportedVersions><SupportedVersion Name="v1_7"><Links>
        <Link Rel="Create" Type="LogonSession" Href="https://em.invalid/api/sessionMngr/?v=v1_7" />
      </Links></SupportedVersion></SupportedVersions></EnterpriseManager>"""
    count_page = (
        '<QueryResult xmlns="http://www.veeam.com/ent/v1.0"><Refs><Ref Type="BackupServerReference" '
        'Name="Backup 1" UID="urn:veeam:BackupServer:1" /></Refs>'
        '<PagingInfo PageNum="1" PageSize="1" PagesCount="2" /></QueryResult>'
    )
    first_catalog_page = count_page
    pool = _EMPool(
        [
            _em_response(200, root),
            _em_response(200, count_page),
            _em_response(200, first_catalog_page),
            _em_response(403, ""),
        ]
    )

    result = em.inspect("https://em.invalid", pool, token=None, show_inventory=True)

    assert result["objects"]["backup_servers"] == [
        {"type": "BackupServerReference", "name": "Backup 1", "uid": "urn:veeam:BackupServer:1"}
    ]
    assert result["sources"]["veeam_enterprise_manager_backup_server_catalog"] == "unknown"
    assert result["object_inventory"]["status"] == "partial"
    manifest = {row["id"]: row for row in result["object_inventory"]["sources"]}
    assert manifest["veeam_enterprise_manager.veeam_enterprise_manager_backup_server_catalog"]["complete"] is False


def test_enterprise_manager_rejects_entity_declaration_split_across_stream_chunks() -> None:
    root = """<EnterpriseManager xmlns="http://www.veeam.com/ent/v1.0">
      <Links><Link Rel="Create" Type="LogonSession" Href="https://em.invalid/api/sessionMngr/?v=latest" /></Links>
      <SupportedVersions><SupportedVersion Name="v1_7"><Links>
        <Link Rel="Create" Type="LogonSession" Href="https://em.invalid/api/sessionMngr/?v=v1_7" />
      </Links></SupportedVersion></SupportedVersions></EnterpriseManager>"""
    count_page = (
        '<QueryResult xmlns="http://www.veeam.com/ent/v1.0"><Refs><Ref Type="BackupServerReference" '
        'Name="Backup 1" UID="urn:veeam:BackupServer:1" /></Refs>'
        '<PagingInfo PageNum="1" PageSize="1" PagesCount="1" /></QueryResult>'
    )
    malicious = '<!DOCTYPE QueryResult [<!ENTITY fixture SYSTEM "file:///never-read">]>' + count_page
    pool = _EMPool(
        [
            _em_response(200, root),
            _em_response(200, count_page),
            _em_response(200, malicious),
        ]
    )

    result = em.inspect("https://em.invalid", pool, token=None, show_inventory=True)

    assert result["objects"] == {}
    assert result["object_inventory"]["status"] == "partial"
    assert any("unsafe_xml_declaration" in reason for reason in result["object_inventory"]["partial_reasons"])


def test_enterprise_manager_malformed_stream_xml_is_incomplete_not_empty() -> None:
    root = """<EnterpriseManager xmlns="http://www.veeam.com/ent/v1.0">
      <Links><Link Rel="Create" Type="LogonSession" Href="https://em.invalid/api/sessionMngr/?v=latest" /></Links>
      <SupportedVersions><SupportedVersion Name="v1_7"><Links>
        <Link Rel="Create" Type="LogonSession" Href="https://em.invalid/api/sessionMngr/?v=v1_7" />
      </Links></SupportedVersion></SupportedVersions></EnterpriseManager>"""
    count_page = (
        '<QueryResult xmlns="http://www.veeam.com/ent/v1.0"><Refs><Ref Type="BackupServerReference" '
        'Name="Backup 1" UID="urn:veeam:BackupServer:1" /></Refs>'
        '<PagingInfo PageNum="1" PageSize="1" PagesCount="1" /></QueryResult>'
    )
    malformed = '<QueryResult xmlns="http://www.veeam.com/ent/v1.0"><Refs>'
    pool = _EMPool(
        [
            _em_response(200, root),
            _em_response(200, count_page),
            _em_response(200, malformed),
        ]
    )

    result = em.inspect("https://em.invalid", pool, token=None, show_inventory=True)

    assert result["objects"] == {}
    assert result["object_inventory"]["status"] == "partial"
    assert result["sources"]["veeam_enterprise_manager_backup_server_catalog"] == "unknown"
