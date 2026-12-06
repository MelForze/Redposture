"""Mocked read-only contract tests for the Enterprise Manager surface."""

from __future__ import annotations

import json
from typing import Any

import pytest

from redposture_core import inventory_live
from redposture_core.cli import main
from redposture_core.clients.http_api import HttpResponse
from redposture_core.inventory_adapters import veeam_enterprise_manager as em

_NS = "http://www.veeam.com/ent/v1.0"


def _response(
    status: int,
    body: str = "",
    *,
    headers: dict[str, str] | None = None,
    error: str | None = None,
    truncated: bool = False,
) -> HttpResponse:
    return HttpResponse(status=status, headers=headers or {}, body=body.encode(), error=error, truncated=truncated)


def _root(
    *, namespace: str = _NS, version: str = "v1_7", session_href: str = "https://em.invalid/api/sessionMngr/?v=latest"
) -> str:
    return f"""<?xml version="1.0" encoding="utf-8"?>
<EnterpriseManager xmlns="{namespace}">
  <Links><Link Rel="Create" Type="LogonSession" Href="{session_href}" /></Links>
  <SupportedVersions><SupportedVersion Name="{version}"><Links>
    <Link Rel="Create" Type="LogonSession" Href="https://em.invalid/api/sessionMngr/?v={version}" />
  </Links></SupportedVersion></SupportedVersions>
</EnterpriseManager>"""


def _query(count: int = 3, *, refs: int = 1, page_size: int = 1, page: int = 1) -> str:
    references = "".join(
        f'<Ref Type="BackupServerReference" Href="https://em.invalid:443/api/backupServers/{index}" Name="fixture-name-{index}" />'
        for index in range(refs)
    )
    return f"""<QueryResult xmlns="{_NS}">
  <Refs>{references}</Refs>
  <PagingInfo PageNum="{page}" PageSize="{page_size}" PagesCount="{count}" />
</QueryResult>"""


def _session(session_id: str = "8e1d30a9-7ea0-4bdb-97ba-12b6cb6c5a01", *, username: str = "fixture\\reader") -> str:
    href = f"https://em.invalid/api/logonSessions/{session_id}"
    return f"""<LogonSession xmlns="{_NS}" Type="LogonSession" Href="{href}">
  <Links><Link Rel="Delete" Type="LogonSession" Href="{href}" /></Links>
  <UserName>{username}</UserName><SessionId>{session_id}</SessionId>
</LogonSession>"""


class _Pool:
    def __init__(self, responses: list[HttpResponse]) -> None:
        self.responses = responses
        self.calls: list[tuple[str, str, dict[str, str], int]] = []

    def request_once(self, method: str, url: str, *, headers: dict[str, str], response_size_cap: int) -> HttpResponse:
        self.calls.append((method, url, headers, response_size_cap))
        return self.responses.pop(0)


def test_anonymous_enterprise_manager_identity_and_exact_bounded_count() -> None:
    pool = _Pool([_response(200, _root()), _response(200, _query(3))])

    result = em.inspect("https://em.invalid", pool, token=None)

    assert result == {
        "product": "veeam_enterprise_manager",
        "status": "identified",
        "product_version": None,
        "auth": {"status": "anonymous"},
        "auth_required": False,
        "auth_required_evidence": {
            "source": "GET /api/query?type=backupServer&pageSize=1",
            "reason": "anonymous_operational_read",
        },
        "inventory": {"supported_api_version": "v1_7", "visible_backup_server_count": 3},
        "sources": {"enterprise_manager_api": "allowed", "backup_servers": "allowed"},
    }
    assert [call[1] for call in pool.calls] == [
        "https://em.invalid:443/api/",
        "https://em.invalid:443/api/query?type=backupServer&pageSize=1",
    ]
    assert all(call[0] == "GET" and call[3] == 65536 for call in pool.calls)
    assert all(call[2] == {"Accept": "application/xml"} for call in pool.calls)
    assert "fixture-name" not in repr(result)


def test_supplied_session_is_used_only_after_public_inventory_denial() -> None:
    pool = _Pool([_response(200, _root()), _response(403), _response(200, _query(1))])

    result = em.inspect("https://em.invalid", pool, token="preissued-session-fixture")

    assert result["product"] == "veeam_enterprise_manager"
    assert result["product_version"] is None
    assert result["auth"] == {"status": "accepted"}
    assert result["inventory"]["visible_backup_server_count"] == 1
    assert pool.calls[1][2] == {"Accept": "application/xml"}
    assert pool.calls[2][2] == {
        "Accept": "application/xml",
        "X-RestSvcSessionId": "preissued-session-fixture",
    }
    assert "preissued-session-fixture" not in repr(result)


def test_public_success_does_not_send_or_accept_supplied_session() -> None:
    pool = _Pool([_response(200, _root()), _response(200, _query(2))])

    result = em.inspect("https://em.invalid", pool, token="unused-session-fixture")

    assert result["auth"] == {"status": "unknown"}
    assert result["inventory"]["visible_backup_server_count"] == 2
    assert len(pool.calls) == 2
    assert all("X-RestSvcSessionId" not in call[2] for call in pool.calls)


def test_rejected_session_never_produces_a_zero_count() -> None:
    pool = _Pool([_response(200, _root()), _response(401), _response(401)])

    result = em.inspect("https://em.invalid", pool, token="invalid-session-fixture")

    assert result["status"] == "identified"
    assert result["auth"] == {"status": "rejected"}
    assert result["sources"]["backup_servers"] == "denied"
    assert "visible_backup_server_count" not in result["inventory"]


def test_username_password_logon_uses_typed_session_and_deletes_it() -> None:
    session_token = "opaque-preissued-by-fixture"
    pool = _Pool(
        [
            _response(200, _root()),
            _response(401),
            _response(
                201,
                _session(),
                headers={"X-RestSvcSessionId": session_token},
            ),
            _response(200, _query(2)),
            _response(204),
        ]
    )

    result = em.inspect(
        "https://em.invalid", pool, token=None, username="fixture\\reader", password="input-only-password"
    )

    assert result["auth"] == {"status": "accepted"}
    assert result["inventory"]["visible_backup_server_count"] == 2
    assert result["sources"]["session_cleanup"] == "allowed"
    assert [call[:2] for call in pool.calls] == [
        ("GET", "https://em.invalid:443/api/"),
        ("GET", "https://em.invalid:443/api/query?type=backupServer&pageSize=1"),
        ("POST", "https://em.invalid:443/api/sessionMngr/?v=v1_7"),
        ("GET", "https://em.invalid:443/api/query?type=backupServer&pageSize=1"),
        ("DELETE", "https://em.invalid:443/api/logonSessions/8e1d30a9-7ea0-4bdb-97ba-12b6cb6c5a01"),
    ]
    assert pool.calls[2][2]["Authorization"].startswith("Basic ")
    assert "input-only-password" not in repr(pool.calls[2][2])
    assert pool.calls[3][2]["X-RestSvcSessionId"] == session_token
    assert pool.calls[4][2]["X-RestSvcSessionId"] == session_token
    assert "input-only-password" not in repr(result) and session_token not in repr(result)


def test_enterprise_manager_bad_password_is_rejected_without_query_or_secret_output() -> None:
    pool = _Pool([_response(200, _root()), _response(401), _response(401)])

    result = em.inspect("https://em.invalid", pool, token=None, username="fixture", password="wrong-secret")

    assert result["auth"] == {"status": "rejected"}
    assert result["sources"]["backup_servers"] == "denied"
    assert "visible_backup_server_count" not in result["inventory"]
    assert len(pool.calls) == 3
    assert "wrong-secret" not in repr(result)


def test_malformed_enterprise_manager_session_is_not_used_and_is_cleaned_if_typed() -> None:
    session_token = "session-for-malformed-body"
    malformed = _session().replace("<UserName>fixture\\reader</UserName>", "")
    pool = _Pool(
        [
            _response(200, _root()),
            _response(403),
            _response(201, malformed, headers={"X-RestSvcSessionId": session_token}),
            _response(204),
        ]
    )

    result = em.inspect("https://em.invalid", pool, token=None, username="fixture", password="secret")

    assert result["auth"] == {"status": "unknown"}
    assert result["sources"]["backup_servers"] == "denied"
    assert result["sources"]["session_cleanup"] == "allowed"
    assert "visible_backup_server_count" not in result["inventory"]
    assert [call[0] for call in pool.calls] == ["GET", "GET", "POST", "DELETE"]
    assert pool.calls[3][2]["X-RestSvcSessionId"] == session_token
    assert session_token not in repr(result) and "secret" not in repr(result)


@pytest.mark.parametrize(
    "body",
    [
        "<EnterpriseManager />",  # Missing exact vendor namespace and typed links.
        _root(namespace="urn:generic-proxy"),
        _root(version="v1_6"),
        _root(session_href="https://other.invalid/api/sessionMngr/?v=latest"),
        _root(session_href="https://em.invalid:443/api/sessionMngr/?v=unexpected"),
        "<!DOCTYPE x [<!ENTITY e SYSTEM 'file:///etc/passwd'>]><EnterpriseManager />",
    ],
)
def test_unconfirmed_root_stops_without_inventory_requests(body: str) -> None:
    pool = _Pool([_response(200, body)])

    result = em.inspect("https://em.invalid", pool, token="unused-session-fixture")

    assert result["status"] == "unverified"
    assert "product" not in result
    assert result["product_version"] is None and result["inventory"] == {}
    assert result["sources"]["enterprise_manager_api"] == "unknown"
    assert len(pool.calls) == 1


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (_query(0, refs=0), 0),
        (_query(2, refs=0), None),
        (_query(1, refs=2), None),
        (_query(1, refs=1, page_size=2), None),
        (_query(1, refs=1, page=2), None),
        (_query(0, refs=1), None),
        (_query(1, refs=1).replace("BackupServerReference", "BackupReference"), None),
        (_query(1, refs=1).replace('PagesCount="1"', 'PagesCount="NaN"'), None),
        ("<QueryResult />", None),
    ],
)
def test_count_requires_exact_single_item_paging_evidence(body: str, expected: int | None) -> None:
    pool = _Pool([_response(200, _root()), _response(200, body)])

    result = em.inspect("https://em.invalid", pool, token=None)

    assert result["sources"]["backup_servers"] == ("allowed" if expected is not None else "unknown")
    if expected is None:
        assert "visible_backup_server_count" not in result["inventory"]
    else:
        assert result["inventory"]["visible_backup_server_count"] == expected


def test_enterprise_manager_cli_surface_is_explicit_and_never_uses_vbr_cves(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    token_file = tmp_path / "session.txt"
    token_file.write_text("session-fixture-never-output\n")
    captured: list[tuple[str, str, dict[str, str]]] = []

    class Pool:
        def __init__(self, **_kwargs: Any) -> None:
            pass

        def request_once(self, method: str, url: str, *, headers: dict[str, str], **_kwargs: Any) -> HttpResponse:
            captured.append((method, url, headers))
            if url.endswith("/api/"):
                return _response(200, _root())
            if "X-RestSvcSessionId" not in headers:
                return _response(401)
            return _response(200, _query(1))

        def close(self) -> None:
            pass

    monkeypatch.setattr(inventory_live, "HttpSessionPool", Pool)
    output = tmp_path / "report.json"
    assert (
        main(
            [
                "veeam",
                "--surface",
                "enterprise-manager",
                "-t",
                "https://em.invalid",
                "--token-file",
                str(token_file),
                "--enum-cve",
                "-f",
                "json",
                "-o",
                str(output),
            ]
        )
        == 0
    )
    payload = output.read_text()
    row = json.loads(payload)["targets"][0]
    assert json.loads(payload)["module"] == "veeam_enterprise_manager"
    assert row["product"] == "veeam_enterprise_manager"
    assert row["product_version"] is None
    assert row["surface"] == "enterprise-manager"
    assert row["auth"]["status"] == "accepted"
    assert row["inventory"]["visible_backup_server_count"] == 1
    assert row["cve_enumeration"]["status"] == "unsupported"
    assert "session-fixture-never-output" not in payload and "fixture-name" not in payload
    assert [item[1] for item in captured] == [
        "https://em.invalid:443/api/",
        "https://em.invalid:443/api/query?type=backupServer&pageSize=1",
        "https://em.invalid:443/api/query?type=backupServer&pageSize=1",
    ]


def test_veeam_surface_parser_default_remains_vbr() -> None:
    from redposture_core.cli_args import build_parser

    parsed = build_parser().parse_args(["veeam", "-t", "https://vbr.invalid"])
    assert parsed.surface == "vbr"
