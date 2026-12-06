"""Vendor-derived Swagger metadata corroborates restricted VBR identity only."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.inventory_adapters import veeam

_BASE = "https://vbr.invalid"
_API = "1.3-rev2"
_SPEC = json.loads((Path(__file__).parent / "fixtures/vbr_swagger_identity.json").read_text())
_UI = '<html><script>var configObject = JSON.parse(\'{"urls":[{"url":"./vendor-contract.json","name":"1.3-rev2"}]}\');</script></html>'
_SERVER = {"vbrId": "b2838e12-c368-4023-8801-a61629788def", "platform": "Windows", "buildVersion": "13.1.2.57"}


def _reply(status: int, document: Any = None, *, fault: str | None = None) -> HttpResponse:
    body = document.encode() if isinstance(document, str) else json.dumps(document or {}).encode()
    return HttpResponse(
        status=status,
        headers={},
        body=body,
        error="damaged reply" if fault == "error" else None,
        truncated=fault == "truncated",
        redirect_history=("https://elsewhere.invalid",) if fault == "redirected" else (),
    )


class _Pool:
    def __init__(
        self,
        *,
        mount: str = "",
        ui: str = _UI,
        spec: Any = None,
        info_status: int = 403,
        anonymous_fault: str | None = None,
        info_fault: str | None = None,
        grant_status: int = 200,
        public_catalog: bool = False,
        catalog_status: int | None = None,
        malformed_grant: bool = False,
        public_metadata: bool = False,
    ) -> None:
        self.mount = mount
        self.ui = ui
        self.spec = copy.deepcopy(_SPEC) if spec is None else spec
        self.info_status = info_status
        self.anonymous_fault = anonymous_fault
        self.info_fault = info_fault
        self.grant_status = grant_status
        self.public_catalog = public_catalog
        self.catalog_status = catalog_status
        self.malformed_grant = malformed_grant
        self.public_metadata = public_metadata
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    def request_once(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
        self.calls.append((method, url, kwargs))
        path = urlsplit(url).path.removeprefix(self.mount)
        headers = kwargs.get("headers", {})
        if path == "/api/v1/serverInfo":
            authenticated = bool(headers.get("Authorization"))
            if self.public_metadata:
                return _reply(200, _SERVER)
            return _reply(
                self.info_status if authenticated else 401,
                fault=self.info_fault if authenticated else self.anonymous_fault,
            )
        if path == "/api/oauth2/token":
            return _reply(
                self.grant_status,
                {}
                if self.malformed_grant
                else {"access_token": "owned-session", "token_type": "bearer", "expires_in": 900},
            )
        if path == "/api/oauth2/logout":
            return _reply(200)
        if path == "/swagger/index.html":
            return _reply(200, self.ui)
        if path == "/swagger/vendor-contract.json":
            return _reply(200, self.spec)
        if path in {"/api/v1/backups", "/api/v1/backupInfrastructure/repositories"}:
            if self.catalog_status is not None:
                return _reply(self.catalog_status)
            if headers.get("Authorization") or self.public_catalog:
                return _reply(200, {"data": [], "pagination": {"total": 0, "count": 0}})
            return _reply(401)
        return _reply(404)

    def close(self) -> None:
        pass


def test_limited_vbr_password_grant_identifies_service_without_faking_build_and_cleans_session() -> None:
    pool = _Pool()
    result = veeam.inspect(_BASE, pool, token=None, username="reader", password="fixture-password")
    assert result["status"] == "identified"
    assert result["product"] == "veeam"
    assert result["product_version"] is None
    assert result["auth"]["status"] == "accepted"
    assert result["auth_required"] is True
    assert result["inventory"]["supported_api_version"] == _API
    assert result["sources"]["server_info"] == "denied"
    assert result["sources"]["swagger_identity"] == "allowed"
    assert result["sources"]["session_cleanup"] == "allowed"
    assert pool.calls[-1][:2] == ("POST", _BASE + "/api/oauth2/logout")
    assert "owned-session" not in repr(result) and "fixture-password" not in repr(result)


def test_limited_vbr_preissued_token_needs_a_protected_read_comparison() -> None:
    pool = _Pool()
    result = veeam.inspect(_BASE, pool, token="preissued")
    assert result["status"] == "identified"
    assert result["auth"]["status"] == "accepted"
    assert result["inventory"]["visible_backup_count"] == 0
    assert any(
        "/api/v1/backupInfrastructure/repositories" in url and "Authorization" not in kwargs["headers"]
        for _, url, kwargs in pool.calls
    )
    assert all("/oauth2/logout" not in url for _, url, _ in pool.calls)


def test_public_swagger_and_public_catalog_do_not_verify_a_supplied_token() -> None:
    pool = _Pool(public_catalog=True)
    result = veeam.inspect(_BASE, pool, token="unverified")
    assert result["status"] == "identified"
    assert result["auth"]["status"] == "unknown"


@pytest.mark.parametrize("fault", ["error", "truncated", "redirected"])
def test_tainted_anonymous_denial_does_not_trigger_swagger_or_password_login(fault: str) -> None:
    pool = _Pool(anonymous_fault=fault)
    result = veeam.inspect(_BASE, pool, token=None, username="reader", password="fixture-password")
    assert result["status"] == "unverified"
    assert result["auth"]["status"] == "unknown"
    assert [urlsplit(url).path for _, url, _ in pool.calls] == ["/api/v1/serverInfo"]


def test_independent_swagger_and_typed_runtime_catalog_allow_a_password_denial_to_remain_rejected() -> None:
    result = veeam.inspect(
        _BASE, _Pool(grant_status=401, public_catalog=True), token=None, username="reader", password="wrong"
    )
    assert result["status"] == "identified"
    assert result["auth"]["status"] == "rejected"


@pytest.mark.parametrize(
    "fault", ["title", "openapi", "revision", "path", "operation", "schema", "schema_type", "bearer"]
)
def test_generic_or_mismatched_openapi_is_not_a_veeam_fingerprint(fault: str) -> None:
    spec = copy.deepcopy(_SPEC)
    if fault == "title":
        spec["info"]["title"] = "Generic API"
    elif fault == "openapi":
        spec["openapi"] = "2.0"
    elif fault == "revision":
        spec["info"]["version"] = "1.3-rev1"
    elif fault == "path":
        spec["paths"].pop("/api/v1/serverInfo")
    elif fault == "operation":
        spec["paths"]["/api/oauth2/token"]["post"]["operationId"] = "GenericLogin"
    elif fault == "schema":
        spec["components"]["schemas"]["ServerInfoModel"]["properties"].pop("vbrId")
    elif fault == "schema_type":
        spec["components"]["schemas"]["ServerInfoModel"]["properties"]["vbrId"]["type"] = "integer"
    else:
        spec["components"]["securitySchemes"]["Bearer"]["scheme"] = "basic"
    pool = _Pool(spec=spec)
    result = veeam.inspect(_BASE, pool, token=None, username="reader", password="pw")
    assert result["status"] == "unverified"
    assert result["auth"]["status"] == "unknown"
    assert result["sources"]["session_cleanup"] == "allowed"


@pytest.mark.parametrize(
    "declared",
    [
        "https://elsewhere.invalid/swagger.json",
        "//elsewhere.invalid/swagger.json",
        "/other-mount/swagger.json",
        "/selected/%2e%2e/other/swagger.json",
        "https://u:p@vbr.invalid/selected/swagger.json",
    ],
)
def test_ui_spec_urls_cannot_escape_selected_origin_or_mount(declared: str) -> None:
    ui = "<script>var configObject = JSON.parse(" + json.dumps(json.dumps({"url": declared})) + ");</script>"
    pool = _Pool(mount="/selected", ui=ui)
    result = veeam.inspect(_BASE + "/selected", pool, token=None)
    assert result["status"] == "unverified"
    assert all(url.startswith(_BASE + "/selected/") for _, url, _ in pool.calls)
    assert len(pool.calls) == 2


def test_no_credentials_require_typed_runtime_read_in_addition_to_public_definition() -> None:
    result = veeam.inspect(_BASE, _Pool(public_catalog=True), token=None)
    assert result["status"] == "identified"
    assert result["auth_required"] is True
    assert result["product_version"] is None


@pytest.mark.parametrize("credential", ["anonymous", "password", "token"])
@pytest.mark.parametrize("catalog_status", [401, 403, 200])
def test_static_full_api_definition_with_only_generic_runtime_failures_is_not_a_confirmed_product(
    credential: str,
    catalog_status: int,
) -> None:
    pool = _Pool(grant_status=401, catalog_status=catalog_status)
    arguments = {"token": "unverified"} if credential == "token" else {"token": None}
    if credential == "password":
        arguments.update(username="reader", password="wrong")
    result = veeam.inspect(_BASE, pool, **arguments)
    assert result["status"] == "unverified"
    assert result["auth"]["status"] == "unknown"
    assert result["auth_required"] is None
    assert result["sources"]["swagger_identity"] == "allowed"
    assert result["product_version"] is None


def test_static_definition_and_malformed_oauth_grant_do_not_confirm_a_service() -> None:
    result = veeam.inspect(
        _BASE, _Pool(malformed_grant=True, catalog_status=403), token=None, username="reader", password="pw"
    )
    assert result["status"] == "unverified"
    assert result["auth"]["status"] == "unknown"


def test_token_proof_finishes_before_the_discovery_access_context_is_created(monkeypatch: pytest.MonkeyPatch) -> None:
    original = veeam.new_collector
    access_contexts = []

    def observe(*args: Any, **kwargs: Any) -> Any:
        collector = original(*args, **kwargs)
        access_contexts.append(collector.source)
        return collector

    monkeypatch.setattr(veeam, "new_collector", observe)
    monkeypatch.setattr(veeam, "_read_catalog", lambda *args, **kwargs: (None, True))
    result = veeam.inspect(_BASE, _Pool(), token="preissued", discover=True)
    assert result["auth"]["status"] == "accepted"
    assert access_contexts == ["authenticated"]


@pytest.mark.parametrize(
    ("grant_status", "expected"), [(200, "accepted"), (401, "rejected"), (403, "unknown"), (503, "unknown")]
)
def test_public_metadata_never_skips_an_explicit_password_check(grant_status: int, expected: str) -> None:
    pool = _Pool(public_metadata=True, grant_status=grant_status)
    result = veeam.inspect(_BASE, pool, token=None, username="reader", password="pw")
    assert result["status"] == "identified"
    assert result["auth"]["status"] == expected
    assert result["product_version"] == "13.1.2.57"
    assert sum(urlsplit(url).path == "/api/oauth2/token" for _, url, _ in pool.calls) == 1
    assert sum(urlsplit(url).path == "/api/oauth2/logout" for _, url, _ in pool.calls) == (grant_status == 200)
    assert all("/swagger/" not in url for _, url, _ in pool.calls)


@pytest.mark.parametrize("public_catalog", [False, True])
def test_public_metadata_token_requires_a_real_protected_read(public_catalog: bool) -> None:
    pool = _Pool(public_metadata=True, public_catalog=public_catalog)
    result = veeam.inspect(_BASE, pool, token="preissued")
    assert result["status"] == "identified"
    assert result["auth"]["status"] == ("unknown" if public_catalog else "accepted")
    assert result["auth_required"] is (False if public_catalog else True)


@pytest.mark.parametrize("mode", ["inline", "initializer", "config"])
def test_known_static_swagger_config_shapes_preserve_the_selected_mount(mode: str) -> None:
    from redposture_core.inventory_adapters.veeam_identity import read_swagger_identity

    ui = '<script>window.ui = SwaggerUIBundle({url:"./vendor-contract.json",dom_id:"#swagger-ui"});</script>'
    if mode == "initializer":
        ui = '<script src="./swagger-initializer.js"></script>'
    elif mode == "config":
        ui = '<script>window.ui=SwaggerUIBundle({configUrl:"./config.json"});</script>'

    class ConfigPool(_Pool):
        def request_once(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
            path = urlsplit(url).path
            if path.endswith("/swagger-initializer.js"):
                self.calls.append((method, url, kwargs))
                return _reply(200, 'window.ui=SwaggerUIBundle({url:"./vendor-contract.json"});')
            if path.endswith("/config.json"):
                self.calls.append((method, url, kwargs))
                return _reply(200, {"url": "./vendor-contract.json"})
            return super().request_once(method, url, **kwargs)

    pool = ConfigPool(mount="/selected", ui=ui)
    result = read_swagger_identity(_BASE + "/selected", pool)
    assert result == {"api_revision": _API, "source": _BASE + "/selected/swagger/vendor-contract.json"}
    assert all(url.startswith(_BASE + "/selected/") for _, url, _ in pool.calls)
    assert all("Authorization" not in kwargs["headers"] for _, _, kwargs in pool.calls)


@pytest.mark.parametrize("path", ["/swagger/index.html", "/swagger/vendor-contract.json"])
@pytest.mark.parametrize("fault", ["error", "truncated", "redirected", "encoding", "oversized"])
def test_tainted_swagger_ui_or_specification_never_confirms_product(path: str, fault: str) -> None:
    from redposture_core.inventory_adapters.veeam_identity import read_swagger_identity

    class FaultPool(_Pool):
        def request_once(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
            response = super().request_once(method, url, **kwargs)
            if urlsplit(url).path != path:
                return response
            if fault == "encoding":
                return HttpResponse(status=200, headers={}, body=b"\xff")
            if fault == "oversized":
                return HttpResponse(status=200, headers={}, body=b"x" * (kwargs["response_size_cap"] + 1))
            return _reply(200, self.ui if path.endswith("index.html") else self.spec, fault=fault)

    assert read_swagger_identity(_BASE, FaultPool()) is None


@pytest.mark.parametrize(
    "ui",
    [
        "<title>Veeam Backup &amp; Replication REST API</title>",
        '<script src="https://elsewhere.invalid/swagger-initializer.js"></script>',
        '<script src="./swagger-ui-bundle.js"></script>',
        '<base href="/other/"><script>SwaggerUIBundle({url:"./vendor-contract.json"});</script>',
        "<script>SwaggerUIBundle({url: computeSpecURL()});</script>",
        '<script>SwaggerUIBundle({url:"./vendor-contract.json" + stolenSuffix});</script>',
    ],
)
def test_no_spec_guessing_javascript_execution_or_title_only_detection(ui: str) -> None:
    from redposture_core.inventory_adapters.veeam_identity import read_swagger_identity

    pool = _Pool(ui=ui)
    assert read_swagger_identity(_BASE, pool) is None
    assert len(pool.calls) == 1


def test_vbr_swagger_fallback_cli_color_plain_reports_and_unknown_build_cve(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    from redposture_core import inventory_live
    from redposture_core.cli import main

    monkeypatch.setattr(inventory_live, "HttpSessionPool", lambda **kwargs: _Pool())
    monkeypatch.setenv("FORCE_COLOR", "1")
    monkeypatch.delenv("NO_COLOR", raising=False)
    arguments = ["veeam", "-t", _BASE, "-u", "reader", "-p", "pw", "--enum-cve"]
    assert main(arguments) == 0
    colored = capsys.readouterr().out
    assert "\x1b[1;94mVEEAM\x1b[0m" in colored
    assert "\x1b[1;92m[+]\x1b[0m \x1b[1;38;5;196mreader:pw\x1b[0m" in colored
    assert "\x1b[1;38;5;208mAPI Version:1.3-rev2\x1b[0m" in colored
    assert "\x1b[1;38;5;208mversion:unknown\x1b[0m" in colored
    assert "version:1.3-rev2" not in colored
    assert main(arguments + ["--no-color"]) == 0
    assert "\x1b" not in capsys.readouterr().out
    for output_format in ("txt", "json"):
        destination = tmp_path / ("vbr." + output_format)
        assert main(arguments + ["-f", output_format, "-o", str(destination)]) == 0
        report = destination.read_text()
        assert "\x1b" not in report
        assert "owned-session" not in report
        if output_format == "json":
            row = json.loads(report)["targets"][0]
            assert row["product_version"] is None
            assert row["inventory"]["supported_api_version"] == _API
            assert row["cve_enumeration"]["status"] == "version_unknown"
            assert all(item.get("assessment") != "confirmed" for item in row["cve_enumeration"]["findings"])
