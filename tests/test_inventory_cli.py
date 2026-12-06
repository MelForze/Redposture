"""Inventory CLI contract with scripted metadata responses."""

from __future__ import annotations

import json
import stat
from pathlib import Path
from typing import Any

import pytest

from redposture_core import inventory_live
from redposture_core.cli import main
from redposture_core.clients.http_api import HttpResponse
from redposture_core.inventory_adapters import ksc, veeam


def _response(status: int, payload: Any) -> HttpResponse:
    return HttpResponse(status=status, headers={}, body=json.dumps(payload).encode())


def test_inventory_report_colors_and_plain_output(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setenv("FORCE_COLOR", "1")
    row: dict[str, Any] = {
        "host": "inventory.invalid",
        "port": 443,
        "status": "identified",
        "product_version": "7.0.32",
        "auth": {"status": "accepted"},
        "auth_required": True,
        "sources": {"hosts": "allowed", "policies": "denied", "config": "unknown"},
        "inventory": {"hosts": 1, "groups": 0},
    }
    colored = inventory_live._render("zabbix", row, color=True)
    for code, value in (
        ("1;96", "[*]"),
        ("1;97", "Zabbix"),
        ("1;38;5;208", "version:7.0.32"),
        ("1;92", "Policies:Access Denied"),
        ("1;38;5;208", "Configuration:Unknown"),
        ("1;38;5;196", "Hosts:1"),
        ("1;92", "Groups:0"),
    ):
        assert f"\x1b[{code}m{value}\x1b[0m" in colored
    plain = inventory_live._render("zabbix", row, color=False)
    assert "\x1b" not in plain
    assert "(auth required:True)" in plain and plain.splitlines()[0].endswith("(version:7.0.32)")
    assert "auth:accepted" not in plain
    row["auth"]["status"] = "anonymous"
    row["auth_required"] = False
    assert "\x1b[1;38;5;196mauth required:False\x1b[0m" in inventory_live._render("zabbix", row, color=True)


@pytest.mark.parametrize(
    ("command", "method", "path", "credential_header", "document", "expected_inventory"),
    [
        (
            "veeam",
            "GET",
            "/api/v1/serverInfo",
            "Authorization",
            {
                "vbrId": "b2838e12-c368-4023-8801-a61629788def",
                "platform": "Windows",
                "buildVersion": "13.1.2.57",
                "name": "not-for-output",
            },
            {"visible_repository_count": 2, "visible_backup_count": 0},
        ),
        (
            "ksc",
            "POST",
            "/api/v1.0/HostGroup.GetStaticInfo",
            "X-KSC-Session",
            {
                "PxgRetVal": {
                    "KLADMSRV_SERVER_VERSION_ID": 100,
                    "KLADMSRV_PRODUCT_NAME": "Kaspersky Security Center Linux",
                    "KLADMSRV_PRODUCT_FULL_VERSION": "16.1.0.388",
                    "KLADMSRV_LINUX_EDITION": True,
                    "KLSRV_NETSIZE": 9,
                    "hostname": "not-for-output",
                }
            },
            {"server_release_id": 100, "linux_edition": True, "network_size": 9},
        ),
    ],
)
def test_private_report_uses_one_origin(
    command: str,
    method: str,
    path: str,
    credential_header: str,
    document: Any,
    expected_inventory: dict[str, Any],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = tmp_path / "token"
    token.write_text("offline-test-fixture\n")
    output = tmp_path / "inventory.json"
    calls: list[tuple[str, str, bool]] = []
    base = "https://[::1]:8000/prefix"

    class Pool:
        def __init__(self, **kwargs: Any) -> None:
            assert kwargs["ca_file"] == str(tmp_path / "ca.pem")

        def request_once(self, verb: str, url: str, *, headers: dict[str, str], **kwargs: Any) -> HttpResponse:
            assert kwargs["response_size_cap"] == 65536
            if command == "ksc":
                assert json.loads(kwargs["body"]) == {"pValues": None}
            else:
                assert headers["x-api-version"] == "1.3-rev2"
            authenticated = credential_header in headers
            calls.append((verb, url, authenticated))
            if not authenticated:
                return _response(401, {})
            assert headers[credential_header].endswith("offline-test-fixture")
            if url.endswith("/repositories?limit=1"):
                return _response(200, {"pagination": {"total": 2, "count": 1}, "data": [{"name": "not-for-output"}]})
            if url.endswith("/backups?limit=1"):
                return _response(200, {"pagination": {"total": 0, "count": 0}, "data": []})
            return _response(200, document)

        def close(self) -> None:
            pass

    monkeypatch.setattr(inventory_live, "HttpSessionPool", Pool)
    args = [
        command,
        "-t",
        base,
        "--tls-ca",
        str(tmp_path / "ca.pem"),
        "--token-file",
        str(token),
        "--enum-cve",
        "-f",
        "json",
        "-o",
        str(output),
    ]
    assert main(args) == 0
    row = json.loads(output.read_text())["targets"][0]
    assert row["status"] == "identified"
    assert row["auth"] == {"status": "accepted"}
    assert row["inventory"] == expected_inventory
    if command == "ksc":
        assert row["cve_enumeration"]["status"] == "coverage_incomplete"
        assert any(
            item["product"] == "ksc_web_console" and item["detected_version"] is None
            for item in row["cve_enumeration"]["assessments"]
        )
    else:
        assert row["cve_enumeration"]["status"] in {"unsupported", "no_matches", "matched"}
    payload = output.read_text()
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    assert "\x1b" not in payload and "not-for-output" not in payload and "offline-test-fixture" not in payload
    assert calls[:2] == [(method, base + path, False), (method, base + path, True)]
    if command == "veeam":
        assert calls[2:] == [
            ("GET", base + "/api/v1/backupInfrastructure/repositories?limit=1", True),
            ("GET", base + "/api/v1/backups?limit=1", True),
        ]
        assert row["sources"] == {"server_info": "allowed", "repositories": "allowed", "backups": "allowed"}
    else:
        assert len(calls) == 2
    assert main(args) == 2
    assert output.read_text() == payload


@pytest.mark.parametrize(
    ("adapter", "status", "document", "source", "expected"),
    [
        (veeam, 200, {"buildVersion": "13.1.2.57"}, "server_info", "unknown"),
        (veeam, 403, {"access": "denied"}, "server_info", "denied"),
        (ksc, 200, {"PxgRetVal": {"KLADMSRV_PRODUCT_FULL_VERSION": "16.1.0.388"}}, "server_metadata", "unknown"),
        (ksc, 403, {"access": "denied"}, "server_metadata", "denied"),
    ],
)
def test_unconfirmed_origin_never_requests_additional_inventory(
    adapter: Any, status: int, document: dict[str, Any], source: str, expected: str
) -> None:
    calls: list[str] = []

    class Pool:
        def request_once(self, _method: str, url: str, **_kwargs: Any) -> HttpResponse:
            calls.append(url)
            return _response(status, document)

    result = adapter.inspect("https://inventory.invalid", Pool(), token=None)

    assert result["status"] == "unverified"
    assert result["product_version"] is None and result["inventory"] == {}
    assert result["auth"] == {"status": "unknown"}
    if adapter is veeam and status in (401, 403):
        assert result["sources"] == {source: expected, "swagger_identity": "unknown"}
        assert len(calls) == 2 and calls[-1] == "https://inventory.invalid/swagger/index.html"
    else:
        assert result["sources"] == {source: expected}
        assert len(calls) == 1


def test_ksc_v17_cli_uses_only_static_metadata_and_forwards_scoped_transport(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = "fixture-preissued-session-marker"
    token_file = tmp_path / "ksc-session"
    token_file.write_text(token + "\n")
    output = tmp_path / "ksc-inventory.json"
    base = "https://ksc.fixture.invalid:8443/prefix"
    ca_file = tmp_path / "fixture-ca.pem"
    proxy_url = "http://127.0.0.1:8081"
    private_marker = "not-a-public-metadata-field"
    document = {
        "PxgRetVal": {
            # Synthetic positive release ID for type checking, not a version mapping.
            "KLADMSRV_SERVER_VERSION_ID": 100,
            "KLADMSRV_PRODUCT_NAME": "Kaspersky Security Center Linux",
            "KLADMSRV_PRODUCT_FULL_VERSION": "17.0.0.3992",
            "KLADMSRV_LINUX_EDITION": True,
            "KLADMSRV_IS_VIRTUAL": False,
            "KLSRV_NETSIZE": True,
            "internal_config": {"private": private_marker},
        }
    }
    calls: list[tuple[str, str, dict[str, str], bytes, int]] = []

    class Pool:
        def __init__(self, **kwargs: Any) -> None:
            assert kwargs["ca_file"] == str(ca_file)
            assert kwargs["proxy"].scheme == "http"
            assert kwargs["proxy"].host == "127.0.0.1"
            assert kwargs["proxy"].port == 8081

        def request_once(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
            calls.append(
                (
                    method,
                    url,
                    kwargs["headers"],
                    kwargs["body"],
                    kwargs["response_size_cap"],
                )
            )
            if len(calls) == 1:
                assert "X-KSC-Session" not in kwargs["headers"]
                return _response(401, {"PxgError": {"code": 401, "message": "anonymous"}})
            assert kwargs["headers"].get("X-KSC-Session") == token
            assert "Authorization" not in kwargs["headers"]
            return _response(200, document)

        def close(self) -> None:
            pass

    monkeypatch.setattr(inventory_live, "HttpSessionPool", Pool)
    assert (
        main(
            [
                "ksc",
                "-t",
                base,
                "--tls-ca",
                str(ca_file),
                "--proxy",
                proxy_url,
                "--token-file",
                str(token_file),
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
    assert row["product"] == "ksc"
    assert row["status"] == "identified"
    assert row["product_version"] == "17.0.0.3992"
    assert row["auth"] == {"status": "accepted"}
    assert row["sources"] == {"server_metadata": "allowed"}
    assert row["inventory"] == {
        "server_release_id": 100,
        "linux_edition": True,
        "virtual_server": False,
    }
    assert len(calls) == 2
    assert [call[:2] for call in calls] == [
        ("POST", base + "/api/v1.0/HostGroup.GetStaticInfo"),
        ("POST", base + "/api/v1.0/HostGroup.GetStaticInfo"),
    ]
    assert all(call[3] == b'{"pValues":null}' and call[4] == 65536 for call in calls)
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    assert "KLSRV_NETSIZE" not in payload
    assert private_marker not in payload and token not in payload and "\x1b" not in payload


@pytest.mark.parametrize(
    ("status", "message"),
    [(401, "session authentication failed"), (403, "session access denied")],
)
def test_ksc_rejected_session_never_confirms_auth_or_identity(status: int, message: str) -> None:
    token = "rejected-session-marker"
    calls: list[tuple[str, str, dict[str, str], bytes]] = []

    class Pool:
        def __init__(self) -> None:
            self.responses = iter(
                [
                    _response(401, {"PxgError": {"code": 401, "message": "anonymous"}}),
                    _response(status, {"PxgError": {"code": status, "message": message}}),
                ]
            )

        def request_once(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
            calls.append((method, url, kwargs["headers"], kwargs["body"]))
            return next(self.responses)

    result = ksc.inspect("https://ksc.fixture.invalid", Pool(), token=token)

    assert result["status"] == "unverified"
    assert result["product_version"] is None
    assert result["auth"] == {"status": "unknown"}
    assert result["sources"] == {"server_metadata": "denied"}
    assert result["inventory"] == {}
    assert len(calls) == 2
    assert all(method == "POST" for method, *_ in calls)
    assert all(url == "https://ksc.fixture.invalid/api/v1.0/HostGroup.GetStaticInfo" for _, url, *_ in calls)
    assert calls[0][2] == {"Content-Type": "application/json", "Accept": "application/json"}
    assert calls[1][2]["X-KSC-Session"] == token
    assert all(body == b'{"pValues":null}' for _, _, _, body in calls)
    assert token not in repr(result) and message not in repr(result)


@pytest.mark.parametrize(
    "document",
    [
        {
            "PxgRetVal": {
                "KLADMSRV_SERVER_VERSION_ID": True,
                "KLADMSRV_PRODUCT_NAME": "Kaspersky Security Center Linux",
                "KLADMSRV_PRODUCT_FULL_VERSION": "17.0.0.3992",
            }
        },
        {
            "PxgRetVal": {
                "KLADMSRV_SERVER_VERSION_ID": 17,
                "KLADMSRV_PRODUCT_NAME": "Kaspersky Security Center Linux",
                "KLADMSRV_PRODUCT_FULL_VERSION": 17.0,
            }
        },
        {
            "PxgRetVal": {
                "KLADMSRV_SERVER_VERSION_ID": 17,
                "KLADMSRV_PRODUCT_NAME": "Other product",
                "KLADMSRV_PRODUCT_FULL_VERSION": "17.0.0.3992",
            }
        },
        {
            "PxgRetVal": {
                "KLADMSRV_SERVER_VERSION_ID": 17,
                "KLADMSRV_PRODUCT_NAME": "Kaspersky Security Center Linux",
                "KLADMSRV_PRODUCT_FULL_VERSION": "17.0.0.3992",
            },
            "PxgError": {"code": 2, "message": "mixed error envelope marker"},
        },
    ],
)
def test_ksc_requires_typed_v17_success_envelope(document: dict[str, Any]) -> None:
    token = "typed-response-session-marker"
    calls: list[tuple[str, str, dict[str, str], bytes]] = []

    class Pool:
        def __init__(self) -> None:
            self.responses = iter([_response(401, {}), _response(200, document)])

        def request_once(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
            calls.append((method, url, kwargs["headers"], kwargs["body"]))
            return next(self.responses)

    result = ksc.inspect("https://ksc.fixture.invalid", Pool(), token=token)

    assert result["status"] == "unverified"
    assert result["product_version"] is None
    assert result["auth"] == {"status": "unknown"}
    assert result["sources"] == {"server_metadata": "unknown"}
    assert result["inventory"] == {}
    assert len(calls) == 2
    assert all(url == "https://ksc.fixture.invalid/api/v1.0/HostGroup.GetStaticInfo" for _, url, *_ in calls)
    assert calls[1][2]["X-KSC-Session"] == token
    assert all(body == b'{"pValues":null}' for _, _, _, body in calls)
    assert token not in repr(result) and "mixed error envelope marker" not in repr(result)


def test_ksc_matching_anonymous_and_session_metadata_keeps_auth_unknown() -> None:
    token = "public-metadata-session-marker"
    metadata = {
        "PxgRetVal": {
            "KLADMSRV_SERVER_VERSION_ID": 17,
            "KLADMSRV_PRODUCT_NAME": "Kaspersky Security Center Linux",
            "KLADMSRV_PRODUCT_FULL_VERSION": "17.0.0.3992",
            "KLSRV_NETSIZE": 1,
        }
    }

    class Pool:
        def __init__(self) -> None:
            self.responses = iter(
                [_response(200, metadata), _response(200, metadata), _response(200, {}), _response(200, {})]
            )
            self.calls: list[tuple[str, str, dict[str, str], bytes]] = []

        def request_once(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
            self.calls.append((method, url, kwargs["headers"], kwargs["body"]))
            return next(self.responses)

    pool = Pool()
    result = ksc.inspect("https://ksc.fixture.invalid", pool, token=token)

    assert result["product"] == "ksc"
    assert result["status"] == "identified"
    assert result["product_version"] == "17.0.0.3992"
    assert result["auth"] == {"status": "unknown"}
    assert result["sources"] == {"server_metadata": "allowed", "session_validity": "unknown"}
    assert result["inventory"] == {"server_release_id": 17, "network_size": 1}
    assert len(pool.calls) == 4
    assert "X-KSC-Session" not in pool.calls[0][2]
    assert pool.calls[1][2]["X-KSC-Session"] == token
    assert all(call[1].endswith("/api/v1.0/HostGroup.GetStaticInfo") for call in pool.calls[:2])
    assert all(call[3] == b'{"pValues":null}' for call in pool.calls[:2])
    assert all(call[1].endswith("/api/v1.0/Session.Ping") and call[3] == b"{}" for call in pool.calls[2:])
    assert "X-KSC-Session" not in pool.calls[2][2]
    assert pool.calls[3][2]["X-KSC-Session"] == token
    assert token not in repr(result)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("buildVersion", "13.1.2"),
        ("platform", "FreeBSD"),
        ("vbrId", "not-a-uuid"),
    ],
)
def test_veeam_requires_documented_typed_server_identity_before_inventory(field: str, value: str) -> None:
    document = {
        "vbrId": "b2838e12-c368-4023-8801-a61629788def",
        "platform": "Windows",
        "buildVersion": "13.1.2.57",
    }
    document[field] = value

    class Pool:
        def __init__(self) -> None:
            self.calls: list[tuple[str, str, dict[str, str]]] = []

        def request_once(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
            self.calls.append((method, url, kwargs["headers"]))
            return _response(200, document)

    pool = Pool()
    result = veeam.inspect("https://vbr.invalid", pool, token=None)

    assert result["status"] == "unverified"
    assert result["product_version"] is None
    assert result["sources"] == {"server_info": "unknown"}
    assert result["inventory"] == {}
    assert pool.calls == [
        (
            "GET",
            "https://vbr.invalid/api/v1/serverInfo",
            {"x-api-version": "1.3-rev2", "Accept": "application/json"},
        )
    ]


def test_veeam_denied_role_catalog_does_not_publish_false_zero_counts() -> None:
    server_info = {
        "vbrId": "b2838e12-c368-4023-8801-a61629788def",
        "platform": "Windows",
        "buildVersion": "13.1.2.57",
    }

    class Pool:
        def __init__(self) -> None:
            self.responses = iter(
                [
                    _response(401, {}),
                    _response(200, server_info),
                    _response(403, {"pagination": {"total": 47, "count": 1}, "data": [{"name": "private"}]}),
                    _response(200, {"pagination": {"total": 0, "count": 0}, "data": []}),
                ]
            )
            self.calls: list[tuple[str, str, dict[str, str]]] = []

        def request_once(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
            self.calls.append((method, url, kwargs["headers"]))
            return next(self.responses)

    pool = Pool()
    result = veeam.inspect("https://vbr.invalid", pool, token="scoped-test-token")

    assert result["product"] == "veeam" and result["status"] == "identified"
    assert result["auth"] == {"status": "accepted"}
    assert result["sources"] == {"server_info": "allowed", "repositories": "denied", "backups": "allowed"}
    assert result["inventory"] == {"visible_backup_count": 0}
    assert pool.calls[0][2] == {"x-api-version": "1.3-rev2", "Accept": "application/json"}
    assert all(call[2].get("Authorization") == "Bearer scoped-test-token" for call in pool.calls[1:])
    assert all(call[2]["x-api-version"] == "1.3-rev2" for call in pool.calls)
    assert "private" not in repr(result) and "scoped-test-token" not in repr(result)


def test_veeam_anonymous_server_info_equivalence_does_not_accept_supplied_token() -> None:
    server_info = {
        "vbrId": "b2838e12-c368-4023-8801-a61629788def",
        "platform": "Windows",
        "buildVersion": "13.1.2.57",
    }

    class Pool:
        def __init__(self) -> None:
            self.responses = iter(
                [
                    _response(200, server_info),
                    _response(200, server_info),
                    _response(200, {"pagination": {"total": 1, "count": 1}, "data": [{}]}),
                    _response(200, {"pagination": {"total": 1, "count": 1}, "data": [{}]}),
                    _response(200, {"pagination": {"total": 0, "count": 0}, "data": []}),
                    _response(200, {"pagination": {"total": 0, "count": 0}, "data": []}),
                ]
            )
            self.calls: list[dict[str, str]] = []

        def request_once(self, _method: str, _url: str, **kwargs: Any) -> HttpResponse:
            self.calls.append(kwargs["headers"])
            return next(self.responses)

    pool = Pool()
    result = veeam.inspect("https://vbr.invalid", pool, token="same-result-token")

    assert result["status"] == "identified"
    assert result["auth"] == {"status": "unknown", "reason": "anonymous_access_not_distinguished"}
    assert result["inventory"] == {"visible_repository_count": 1, "visible_backup_count": 0}
    assert "Authorization" not in pool.calls[0]
    assert pool.calls[1]["Authorization"] == "Bearer same-result-token"
    assert pool.calls[2]["Authorization"] == "Bearer same-result-token"
    assert "Authorization" not in pool.calls[3]
    assert pool.calls[4]["Authorization"] == "Bearer same-result-token"
    assert "Authorization" not in pool.calls[5]
    assert len(pool.calls) == 6
    assert "same-result-token" not in repr(result)


@pytest.mark.parametrize(
    ("target", "has_token", "error"),
    [
        ("https://x.invalid,https://y.invalid", False, "one explicit"),
        ("https://x\x9b.invalid", False, "one explicit"),
        ("https://somebody@x.invalid/", False, "without URL credentials"),
        ("http://x.invalid", True, "require HTTPS"),
        ("https://x.invalid:0", False, "port must be positive"),
        ("https://x.invalid", True, "one printable token"),
    ],
)
def test_reject_invalid_input_before_request(
    target: str,
    has_token: bool,
    error: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    token = tmp_path / "token"
    token.write_text("one\ntwo\n")

    def must_not_connect(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("expected local validation first")

    monkeypatch.setattr(inventory_live, "HttpSessionPool", must_not_connect)
    flags = ["--token-file", str(token)] if has_token else []
    assert main(["veeam", "-t", target, *flags]) == 2
    assert error in capsys.readouterr().err


@pytest.mark.parametrize(
    ("product", "version", "cve", "status"),
    [
        ("splunk", "10.0.6", "CVE-2026-20253", "matched"),
        ("splunk", "10.0.7", "CVE-2026-20253", "no_matches"),
        ("splunk", "10.1.0", "CVE-2026-20253", "no_matches"),
        ("veeam", "13.1.1.18", "CVE-2026-108142", "matched"),
        ("veeam", "13.1.2.57", "CVE-2026-108142", "no_matches"),
        ("zabbix", "7.0.0", "CVE-2024-36460", "version_match_unverified"),
        ("zabbix", "7.0.1rc1", "CVE-2024-36460", "no_matches"),
        ("graylog", "5.1.10", "CVE-2024-24824", "version_match_unverified"),
        ("graylog", "5.1.11", "CVE-2024-24824", "no_matches"),
        ("fleetdm", "4.86.9", "CVE-2026-103264", "matched"),
        ("fleetdm", "4.87.0", "CVE-2026-103264", "no_matches"),
    ],
)
def test_inventory_advisories_report_only_version_candidates(product: str, version: str, cve: str, status: str) -> None:
    result = inventory_live._cves(
        product,
        {
            "status": "identified",
            "product": product,
            "product_version": version,
            "auth": {"status": "unknown"},
        },
    )
    assert result["status"] == status
    assessment = next(item for item in result["assessments"] if item["id"] == cve)
    assert assessment["verification"]["status"] == "not_checked"
    assert assessment["applicability"]["vulnerability_confirmed"] is False
    assert assessment["version_status"] == ("outside_affected_range" if status == "no_matches" else "affected_range")
    if status == "matched":
        assert assessment["applicability"]["status"] == "unknown"
