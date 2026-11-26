"""Returned static configuration uses reviewed built-ins and the current actor only."""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.clients.http_api import HttpResponse
from redposture_core.modules.vault import actions
from redposture_core.scheduler import NestedSchedulerCancelled

BASE = "http://qa:8200"
TOKEN = "owned-static-vault-token"
CARRIER = "https://reader:qa-static-config!42@issuer.invalid/cert"
MOUNT = "team/pki/"
URLS = {
    "issuing_certificates": [CARRIER],
    "crl_distribution_points": [],
    "delta_crl_distribution_points": [],
    "ocsp_servers": [],
    "enable_templating": False,
}
CLUSTER = {"path": "", "aia_path": ""}


def mount(engine: str, **overrides: Any) -> dict[str, Any]:
    return {
        "type": engine,
        "description": "owned QA engine",
        "options": {},
        "running_plugin_version": "v1.21.0+builtin.vault",
        "running_sha256": "",
        **overrides,
    }


class Pool:
    def __init__(self, mounts: dict[str, Any], routes: dict[str, Any], *, token: str | None = TOKEN) -> None:
        self.mounts, self.routes, self.token = mounts, routes, token
        self.calls: list[tuple[str, str]] = []

    def _check(self, method: str, url: str, kwargs: dict[str, Any]) -> str:
        assert method == "GET", "new configuration reads cannot mutate or generate leases"
        assert url.startswith(BASE + "/v1/")
        assert kwargs["headers"].get("X-Vault-Token") == self.token
        path = url.removeprefix(BASE)
        self.calls.append((method, path))
        assert not any(
            word in path.split("/")
            for word in ("creds", "static-creds", "issue", "sign", "rotate", "reset", "reload", "export", "backup")
        )
        return path

    def request(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
        path = self._check(method, url, kwargs)
        assert path == "/v1/sys/mounts", "new config path must not do bounded GET then stream retry"
        return HttpResponse(200, json.dumps({"data": self.mounts}).encode(), {})

    def request_stream(self, method: str, url: str, *, on_response: Any, on_chunk: Any, **kwargs: Any) -> HttpResponse:
        path = self._check(method, url, kwargs)
        assert kwargs["allow_cross_origin_redirects"] is False
        assert kwargs["preserve_authorization_on_cross_origin"] is False
        reply = self.routes[path]
        if isinstance(reply, BaseException):
            raise reply
        code, body = reply
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        on_response(code, {"Content-Type": "application/json"})
        for offset in range(0, len(raw), 7):
            on_chunk(raw[offset : offset + 7])
        return HttpResponse(code, b"", {})


def context(pool: Pool, *, selected: str | None = MOUNT, discover: bool = True, show_auth: bool = False) -> Any:
    return SimpleNamespace(
        host="qa",
        port=8200,
        target=SimpleNamespace(scheme="http", path=""),
        args=SimpleNamespace(
            discover=discover, discover_time=30, mount=selected, show_mounts=False, show_auth=show_auth
        ),
        credential=SimpleNamespace(token=TOKEN),
        lifecycle_state=SimpleNamespace(http=pool),
        cancelled=lambda: False,
        live_emit=lambda _rows: None,
    )


def prior(*, token_valid: bool | None = True) -> dict[str, Any]:
    return {
        "host": "qa",
        "port": 8200,
        "is_vault": True,
        "initialized": True,
        "sealed": False,
        "status": "valid_credentials" if token_valid is True else "open_no_auth",
        "token_valid": token_valid,
        "provided_credentials_ok": token_valid,
        "api_endpoint": BASE,
    }


def routes(*, urls: Any = None, cluster: Any = None) -> dict[str, Any]:
    return {
        "/v1/" + MOUNT + "config/urls": (200, {"data": URLS if urls is None else urls}),
        "/v1/" + MOUNT + "config/cluster": (200, {"data": CLUSTER if cluster is None else cluster}),
    }


def source(report: dict[str, Any], name: str) -> dict[str, Any]:
    return next(row for row in report["sources"] if row["id"] == name)


def test_selected_pki_reads_exact_mount_once_with_own_token() -> None:
    pool = Pool({MOUNT: mount("pki"), "other/": mount("pki")}, routes())
    record = actions.data_record(context(pool), prior())
    report = record["content_discovery"]
    matches = [row for row in report["findings"] if row["value"] == CARRIER]
    assert len(matches) == 1
    assert "team/pki/config/urls" in matches[0]["object_path"]
    assert "issuing_certificates[0]" in matches[0]["object_path"]
    assert source(report, "vault.static_pki_urls")["read"] == 1
    assert source(report, "vault.static_pki_urls")["complete"] is True
    assert not record.get("kv_discovery_partial"), "valid static selection isn't an unavailable KV mount"
    assert record["token_valid"] is True
    assert pool.calls == [
        ("GET", "/v1/sys/mounts"),
        ("GET", "/v1/" + MOUNT + "config/urls"),
        ("GET", "/v1/" + MOUNT + "config/cluster"),
    ]


def test_valid_empty_pki_config_is_read_not_fabricated_missing_source() -> None:
    empty = {**URLS, "issuing_certificates": []}
    pool = Pool({MOUNT: mount("pki")}, routes(urls=empty))
    report = actions.data_record(context(pool), prior())["content_discovery"]
    assert not report["findings"]
    for name in ("vault.static_pki_urls", "vault.static_pki_cluster"):
        row = source(report, name)
        assert row["read"] == 1 and row["complete"] is True and not row["denied"]


@pytest.mark.parametrize("engine", ["ldap", "openldap"])
def test_secrets_ldap_returned_config_uses_exact_alias_without_bindpass_recovery(engine: str) -> None:
    data = {
        "url": "ldap://directory.invalid",
        "binddn": "cn=reader,dc=qa",
        "groupfilter": "(opaque=glpat-abcdefghijklmnopqrstuv)",
        "certificate": "",
        "starttls": False,
        "insecure_tls": False,
    }
    pool = Pool(
        {
            "directory/": mount(
                engine, running_plugin_version="v0.17.0+builtin" if engine == "openldap" else "v1.21.0+builtin.vault"
            )
        },
        {"/v1/directory/config": (200, {"data": data})},
    )
    report = actions.data_record(context(pool, selected="directory/"), prior())["content_discovery"]
    assert {row["value"] for row in report["findings"]} == {"glpat-abcdefghijklmnopqrstuv"}
    assert all(
        "directory/config" in row["object_path"] and "groupfilter" in row["object_path"] for row in report["findings"]
    )
    assert source(report, "vault.static_ldap_configuration")["read"] == 1
    assert not any("/auth/" in path for _method, path in pool.calls)
    assert not any("bindpass" in row["object_path"] for row in report["findings"])


@pytest.mark.parametrize("code", [401, 403, 404, 429, 503])
def test_http_failure_has_source_specific_denied_or_unknown_without_actor_reclassification(code: int) -> None:
    responses = routes()
    responses["/v1/" + MOUNT + "config/urls"] = (code, {"errors": ["owned full cause"]})
    pool = Pool({MOUNT: mount("pki")}, responses)
    record = actions.data_record(context(pool), prior())
    row = source(record["content_discovery"], "vault.static_pki_urls")
    assert row["read"] == 0 and row["complete"] is False
    assert row["denied"] == int(code in {401, 403})
    assert record["token_valid"] is True and record["provided_credentials_ok"] is True
    assert len([path for _method, path in pool.calls if path.endswith("config/urls")]) == 1


@pytest.mark.parametrize("data", [{}, {"errors": ["not config"]}, {"issuing_certificates": "not-array"}])
def test_generic_or_malformed_200_is_not_a_read_configuration(data: Any) -> None:
    pool = Pool({MOUNT: mount("pki")}, routes(urls=data))
    report = actions.data_record(context(pool), prior())["content_discovery"]
    row = source(report, "vault.static_pki_urls")
    assert row["read"] == 0 and row["complete"] is False and not row["denied"]
    assert not report["findings"]


@pytest.mark.parametrize("engine", ["database", "custom-engine"])
def test_unreviewed_or_backend_initializing_engine_remains_unrequested(engine: str) -> None:
    pool = Pool({"app/": mount(engine)}, {})
    report = actions.data_record(context(pool, selected="app/"), prior())["content_discovery"]
    assert pool.calls == [("GET", "/v1/sys/mounts")]
    assert not report["findings"]
    assert source(report, "vault.unsupported_engines")["unsupported"] is True


def test_explicit_external_plugin_is_not_assumed_to_implement_builtin_contract() -> None:
    pool = Pool({MOUNT: mount("pki", running_sha256="a" * 64, running_plugin_version="v9.0.0")}, {})
    report = actions.data_record(context(pool), prior())["content_discovery"]
    assert pool.calls == [("GET", "/v1/sys/mounts")]
    assert report["status"] != "complete"


def test_without_discover_no_new_config_rpc() -> None:
    pool = Pool({MOUNT: mount("pki")}, {})
    assert actions.data_record(context(pool, discover=False), prior()) == prior()
    assert pool.calls == []


def test_anonymous_configuration_read_does_not_borrow_supplied_unverified_token() -> None:
    pool = Pool({MOUNT: mount("pki")}, routes(), token=None)
    record = actions.data_record(context(pool), prior(token_valid=None))
    assert record["token_valid"] is None and record["provided_credentials_ok"] is None
    assert CARRIER in {row["value"] for row in record["content_discovery"]["findings"]}
    assert record["inventory_source"] == "anonymous"


@pytest.mark.parametrize("fmt", ["txt", "json"])
def test_outer_data_hook_retains_completed_config_and_stops_follow_on_after_cancel(tmp_path: Path, fmt: str) -> None:
    from redposture_core.cli_args import parse_args
    from redposture_core.data_discovery import render_discovery
    from redposture_core.discovery_values import iter_json_chunks
    from redposture_core.modules.vault import stage
    from redposture_core.stage_runtime import LineOutputSink

    responses = routes()
    responses["/v1/" + MOUNT + "config/cluster"] = NestedSchedulerCancelled("owned-config-later-cancel: full cause")
    pool = Pool({MOUNT: mount("pki")}, responses)
    ctx = context(pool, show_auth=True)
    args = parse_args(["vault", "-t", "qa:8200", "--discover", "--mount", MOUNT, "--show-auth", "--no-color"])
    ctx.args = args
    spec = stage.build_vault_spec(args)
    assert spec.data is not None
    record = spec.data(ctx, AuditRecord.from_mapping(prior(), module="vault")).to_dict()
    assert record["partial"] is True and record["cancelled"] is True
    assert record["error"] == "owned-config-later-cancel: full cause"
    assert record["token_valid"] is True and record["provided_credentials_ok"] is True
    report = record["content_discovery"]
    assert source(report, "vault.static_pki_urls")["complete"] is True
    assert source(report, "vault.static_pki_cluster")["complete"] is False
    assert CARRIER in {row["value"] for row in report["findings"]}
    assert not any(path == "/v1/sys/auth" for _method, path in pool.calls)
    path = tmp_path / ("saved." + fmt)
    sink = LineOutputSink(str(path), lambda _line: None)
    sink.prepare()
    try:
        if fmt == "json":
            sink.emit_json_chunks(iter_json_chunks(record))
        else:
            sink.emit_many(render_discovery("vault", record))
    finally:
        sink.close()
    wire = path.read_text()
    assert "\x1b" not in wire
    if fmt == "json":
        saved = json.loads(wire)
        assert CARRIER in {row["value"] for row in saved["content_discovery"]["findings"]}
        assert saved["error"] == record["error"]
    else:
        assert CARRIER in wire and "team/pki/config/urls" in wire


def test_early_cancel_with_catalogue_only_still_propagates() -> None:
    responses = routes()
    responses["/v1/" + MOUNT + "config/urls"] = NestedSchedulerCancelled("owned-early-config-cancel")
    pool = Pool({MOUNT: mount("pki")}, responses)
    with pytest.raises(NestedSchedulerCancelled, match="owned-early-config-cancel"):
        actions.data_record(context(pool), prior())
    assert not any(path.endswith("config/cluster") for _method, path in pool.calls)


def test_closed_model_prefix_survives_trailing_corruption_without_complete_claim() -> None:
    responses = routes()
    responses["/v1/" + MOUNT + "config/urls"] = (
        200,
        b'{"data":' + json.dumps(URLS).encode() + b',"warnings":["unfinished',
    )
    pool = Pool({MOUNT: mount("pki")}, responses)
    report = actions.data_record(context(pool), prior())["content_discovery"]
    assert CARRIER in {row["value"] for row in report["findings"]}
    row = source(report, "vault.static_pki_urls")
    assert row["read"] == 1 and row["complete"] is False
    assert report["status"] == "partial"


def test_large_returned_carrier_has_full_value_sha_and_physical_place() -> None:
    import hashlib

    from redposture_core.discovery_values import DiskBackedText

    carrier = "https://reader:" + "qA7!" * 32768 + "@issuer.invalid/cert"
    pool = Pool({MOUNT: mount("pki")}, routes(urls={**URLS, "issuing_certificates": [carrier]}))
    report = actions.data_record(context(pool), prior())["content_discovery"]
    expected = hashlib.sha256(carrier.encode()).hexdigest()
    matches = []
    for row in report["findings"]:
        value = row["value"]
        chunks = value.iter_text_chunks() if isinstance(value, DiskBackedText) else (value,)
        h = hashlib.sha256()
        for chunk in chunks:
            h.update(chunk.encode())
        if h.hexdigest() == expected:
            matches.append(row)
    assert len(matches) == 1
    assert "issuing_certificates[0]" in matches[0]["object_path"]


def test_builtin_identity_absent_is_not_silently_assumed() -> None:
    pool = Pool({MOUNT: {"type": "pki", "options": {}}}, {})
    report = actions.data_record(context(pool), prior())["content_discovery"]
    assert pool.calls == [("GET", "/v1/sys/mounts")]
    assert report["status"] != "complete"


@pytest.mark.parametrize(
    "wire",
    [
        b'{"data":{"issuing_certificates":["https://reader:unfinished!42@issuer.invalid/cert"],',
        b'{"data":{"issuing_certificates":["https://reader:unfinished!42@issuer.invalid/cert',
        b'{"errors":[],"data":' + json.dumps(URLS).encode() + b"}",
        b'{"data":' + json.dumps({**URLS, "enable_templating": "false"}).encode() + b"}",
        b'{"data":' + json.dumps({**URLS, "ocsp_servers": [7]}).encode() + b"}",
    ],
)
def test_unclosed_or_untyped_model_has_no_acknowledged_configuration(wire: bytes) -> None:
    responses = routes()
    responses["/v1/" + MOUNT + "config/urls"] = (200, wire)
    report = actions.data_record(context(Pool({MOUNT: mount("pki")}, responses)), prior())["content_discovery"]
    row = source(report, "vault.static_pki_urls")
    assert row["read"] == 0 and row["complete"] is False
    assert not report["findings"]


@pytest.mark.parametrize("fault", ["utf8", "gzip-crc", "gzip-truncated", "timeout", "duplicate"])
def test_closed_model_prefix_keeps_full_value_before_late_transport_or_envelope_fault(fault: str) -> None:
    import gzip

    raw = b'{"data":' + json.dumps(URLS).encode() + b',"warnings":[]}'
    headers = {"Content-Type": "application/json"}
    if fault == "utf8":
        raw = raw[:-1] + b',"late":"\xff"}'
    elif fault.startswith("gzip"):
        raw = gzip.compress(raw)
        headers["Content-Encoding"] = "gzip"
        raw = raw[:-1] + bytes([raw[-1] ^ 255]) if fault == "gzip-crc" else raw[:-4]
    elif fault == "duplicate":
        raw = raw[:-1] + b',"data":{}}'

    class FaultPool(Pool):
        def request_stream(
            self, method: str, url: str, *, on_response: Any, on_chunk: Any, **kwargs: Any
        ) -> HttpResponse:
            if url.endswith("config/cluster"):
                return super().request_stream(method, url, on_response=on_response, on_chunk=on_chunk, **kwargs)
            self._check(method, url, kwargs)
            on_response(200, headers)
            on_chunk(raw)
            return HttpResponse(
                200,
                b"",
                headers,
                error="owned read timeout" if fault == "timeout" else None,
                truncated=fault == "timeout",
            )

    report = actions.data_record(context(FaultPool({MOUNT: mount("pki")}, routes())), prior())["content_discovery"]
    assert CARRIER in {row["value"] for row in report["findings"]}
    row = source(report, "vault.static_pki_urls")
    assert row["read"] == 1 and row["complete"] is False and not row["denied"]
    assert report["status"] == "partial"


@pytest.mark.parametrize(
    "version,sha",
    [
        ("v1.21.1+builtin.vault", ""),
        ("v2.0.0+builtin.vault", ""),
        ("v1.21.0", ""),
        ("v1.21.0+builtin.vault", "a" * 64),
    ],
)
def test_unreviewed_plugin_versions_are_explicitly_unsupported_without_a_config_request(version: str, sha: str) -> None:
    pool = Pool({MOUNT: mount("pki", running_plugin_version=version, running_sha256=sha)}, {})
    report = actions.data_record(context(pool), prior())["content_discovery"]
    assert pool.calls == [("GET", "/v1/sys/mounts")]
    row = source(report, "vault.unsupported_engines")
    assert row["unsupported"] is True and row["read"] == 0
    assert all(
        source(report, "vault." + name)["requested"] == 0
        for name in ("static_pki_urls", "static_pki_cluster", "static_ldap_configuration")
    )


def test_no_selected_other_mount_source_is_requested() -> None:
    pool = Pool({MOUNT: mount("pki"), "directory/": mount("ldap"), "database/": mount("database")}, routes())
    report = actions.data_record(context(pool), prior())["content_discovery"]
    assert source(report, "vault.static_ldap_configuration")["requested"] == 0
    assert not any("directory" in path or "database" in path for _method, path in pool.calls)


@pytest.mark.parametrize("streamed", [False, True])
def test_mount_catalogue_retains_plugin_contract_identity(streamed: bool) -> None:
    from redposture_core.modules.token_api import ReadBudget

    catalogue = {MOUNT: mount("pki"), "unreviewed/": mount("pki", running_sha256="a" * 64)}
    rows: Iterable[dict[str, Any]] | None
    if not streamed:
        rows = actions._mount_rows(catalogue)
    else:

        class CataloguePool(Pool):
            def request_stream(
                self, method: str, url: str, *, on_response: Any, on_chunk: Any, **kwargs: Any
            ) -> HttpResponse:
                self._check(method, url, kwargs)
                raw = json.dumps({"data": catalogue}).encode()
                on_response(200, {"Content-Type": "application/json"})
                for offset in range(0, len(raw), 13):
                    on_chunk(raw[offset : offset + 13])
                return HttpResponse(200, b"", {})

        ctx = context(CataloguePool(catalogue, {}))
        rows = actions._stream_mounts(actions._client(ctx), BASE, TOKEN, ReadBudget(ctx.args))
        assert rows is not None
    assert {(row["path"], row["running_plugin_version"], row["running_sha256"]) for row in rows} == {
        (name, item["running_plugin_version"], item["running_sha256"]) for name, item in catalogue.items()
    }


@pytest.mark.parametrize("streamed", [False, True])
def test_missing_plugin_checksum_is_not_assumed_empty_in_either_catalogue_reader(streamed: bool) -> None:
    metadata = mount("pki")
    del metadata["running_sha256"]

    class MissingChecksumPool(Pool):
        def request(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
            if not streamed:
                return super().request(method, url, **kwargs)
            path = self._check(method, url, kwargs)
            assert path == "/v1/sys/mounts"
            return HttpResponse(200, b'{"data":{', {}, truncated=True)

        def request_stream(
            self, method: str, url: str, *, on_response: Any, on_chunk: Any, **kwargs: Any
        ) -> HttpResponse:
            path = self._check(method, url, kwargs)
            assert path == "/v1/sys/mounts", "missing plugin identity cannot authorize a new config RPC"
            on_response(200, {"Content-Type": "application/json"})
            on_chunk(json.dumps({"data": self.mounts}).encode())
            return HttpResponse(200, b"", {})

    pool = MissingChecksumPool({MOUNT: metadata}, {})
    report = actions.data_record(context(pool), prior())["content_discovery"]
    assert source(report, "vault.unsupported_engines")["unsupported"] is True
    assert source(report, "vault.static_pki_urls")["requested"] == 0
    assert source(report, "vault.static_pki_cluster")["requested"] == 0
    assert all(path == "/v1/sys/mounts" for _method, path in pool.calls)
