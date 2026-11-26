"""UNEXECUTED private RED draft: no normal test-tree or producer changes.

Copy/run only after root approves design and grants the sequential lease.
Host traversal tests use the current audit entry point. Typed reader tests target
the PROPOSED stream_proxmox_config_response, not the permissive old generic reader.
The new reader is intentionally absent before implementation; tests have not run.
The actual outer cancellation/selector contracts remain explicit matrix items,
not falsely claimed covered by this draft's reader-only tests.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.modules.proxmox import actions
from tests.test_proxmox_discovery_stream import Pool


@pytest.fixture(autouse=True)
def forbid_unconfigured_network(monkeypatch):
    def forbidden_pool(**_kwargs):
        raise AssertionError("test must inject an explicit transport; no real network permitted")

    monkeypatch.setattr(actions, "HttpSessionPool", forbidden_pool)


def read(body, endpoint, **kwargs):
    """Proposed strict config entrypoint; do not alias the old generic stream."""
    import time

    from redposture_core.modules.proxmox import discovery

    reader = discovery.stream_proxmox_config_response
    return reader(
        Pool(body, kwargs.pop("status", 200)),
        "http://qa.invalid/api2/json" + endpoint,
        endpoint,
        headers={},
        timeout=1,
        deadline=time.monotonic() + 30,
        **kwargs,
    )


def audit(monkeypatch, *, discover=True, overrides=None, actor="reader", scope=None):
    calls = []
    auth_headers = {"Authorization": "PVEAPIToken=" + actor + "@pve!qa=own-fixture"}
    responses = {
        "/storage": (
            200,
            {"data": [{"storage": "qa-backup", "type": "pbs", "options": "API_TOKEN=qa-storage-returned-token"}]},
        ),
        "/access/domains": (200, {"data": [{"realm": "qa-oidc", "type": "openid", "comment": "QA realm"}]}),
        "/access/domains/qa-oidc": (200, {"data": {"type": "openid", "client-key": "qa-returned-client-secret"}}),
    }
    responses.update(overrides or {})

    def request(_host, _port, path, *_args, **kwargs):
        calls.append((path, dict(kwargs.get("auth_headers") or {}), kwargs.get("method", "GET")))
        status, body = responses.get(path, (200, {"data": [] if path == "/nodes" else {}}))
        return status, json.dumps(body).encode(), {"Server": "pve-api-daemon"}, None

    class StreamPool:
        def request_stream(self, method, url, *, on_response, on_chunk, headers, **_kwargs):
            path = urlsplit(url).path.removeprefix("/api2/json")
            sent_auth = {key: headers[key] for key in auth_headers if key in headers}
            status, body, response_headers, error = request(
                "qa.invalid", 8006, path, auth_headers=sent_auth, method=method
            )
            assert error is None
            on_response(status, response_headers)
            for offset in range(0, len(body), 113):
                on_chunk(body[offset : offset + 113])
            return HttpResponse(status, b"", response_headers)

    monkeypatch.setattr(actions, "_proxmox_request", request)
    result = actions._audit_proxmox_host(
        "qa.invalid",
        8006,
        1,
        0,
        "",
        False,
        True,
        None,
        discover_creds=discover,
        _discover_time=30,
        _resolved_auth=(auth_headers, "pveapitoken", actor + "@pve", None, []),
        _transport_pool=StreamPool(),
        **(scope or {}),
    )
    return result, calls, auth_headers


def test_global_storage_uses_returned_full_index_once_without_stronger_detail(monkeypatch):
    record, calls, _headers = audit(monkeypatch)
    paths = [x[0] for x in calls]
    assert paths.count("/storage") == 1
    assert not any(path.startswith("/storage/") for path in paths)
    assert any(f["sample"] == "qa-storage-returned-token" and f["endpoint"] == "/storage" for f in record["findings"])
    rows = {x["id"]: x for x in record["discover_sources"]}
    assert rows["proxmox.global_storage_config"]["requested"] == 1
    assert rows["proxmox.global_storage_config"]["read"] == 1
    assert rows["proxmox.global_storage_config"]["complete"] is True


def test_realm_login_metadata_does_not_replace_actual_config_detail(monkeypatch):
    record, calls, _headers = audit(monkeypatch)
    paths = [x[0] for x in calls]
    assert paths.count("/access/domains") == paths.count("/access/domains/qa-oidc") == 1
    assert any(
        f["sample"] == "qa-returned-client-secret" and f["endpoint"] == "/access/domains/qa-oidc"
        for f in record["findings"]
    )
    rows = {x["id"]: x for x in record["discover_sources"]}
    assert rows["proxmox.realm_catalog"]["complete"] is True
    assert rows["proxmox.realm_configs"]["read"] == 1


def test_new_config_requests_preserve_selected_actor_and_never_write(monkeypatch):
    _record, calls, headers = audit(monkeypatch)
    selected = [x for x in calls if x[0] in {"/storage", "/access/domains", "/access/domains/qa-oidc"}]
    assert len(selected) == 3
    assert all(actor == headers and method == "GET" for _path, actor, method in selected)
    assert not any("sync" in path or "exec" in path or "check-connection" in path for path, _actor, _method in calls)


def test_no_new_config_requests_without_discover(monkeypatch):
    _record, calls, _headers = audit(monkeypatch, discover=False)
    assert not any(path == "/storage" or path.startswith("/access/domains") for path, _actor, _method in calls)


@pytest.mark.parametrize("status", [401, 403, 404, 405, 429, 500, 501, 503])
def test_realm_config_failure_is_source_local_partial_not_auth_failure(monkeypatch, status):
    record, calls, _headers = audit(monkeypatch, overrides={"/access/domains/qa-oidc": (status, {"data": None})})
    rows = {x["id"]: x for x in record["discover_sources"]}
    assert rows["proxmox.global_storage_config"]["complete"] is True
    source = rows["proxmox.realm_configs"]
    assert source["requested"] == 1 and source["read"] == 0 and not source["complete"]
    assert source["denied"] == int(status in {401, 403})
    assert source["unsupported"] == (status in {404, 405, 501})
    assert record["partial"] is True
    assert record["is_proxmox"] is True and record["status"] == "token_ok"
    assert any(f["sample"] == "qa-storage-returned-token" for f in record["findings"])


@pytest.mark.parametrize("endpoint,identity", [("/storage", "storage"), ("/access/domains", "realm")])
@pytest.mark.parametrize(
    "case",
    [
        "empty",
        "one",
        "null",
        "object",
        "scalar-row",
        "missing-id",
        "missing-type",
        "bool-id",
        "numeric-id",
        "blank-id",
        "mixed",
    ],
)
def test_new_catalogues_require_typed_closed_data_rows(endpoint, identity, case):
    valid = {identity: "qa-entry", "type": "pbs" if identity == "storage" else "openid"}
    values: dict[str, Any] = {
        "empty": [],
        "one": [valid],
        "null": None,
        "object": {},
        "scalar-row": ["ordinary"],
        "missing-id": [{"type": valid["type"]}],
        "missing-type": [{identity: "qa-entry"}],
        "bool-id": [{**valid, identity: True}],
        "numeric-id": [{**valid, identity: 7}],
        "blank-id": [{**valid, identity: " "}],
        "mixed": [valid, {}],
    }
    status, payload, headers, error = read(json.dumps({"data": values[case]}).encode(), endpoint)
    assert status == 200 and error is None
    if case in {"empty", "one"}:
        assert "x-redposture-discovery-error" not in headers
        assert payload.catalogue_error is None
    else:
        assert headers.get("x-redposture-discovery-error")
        assert payload.catalogue_error


@pytest.mark.parametrize("endpoint", ["/storage", "/access/domains"])
def test_wrong_envelope_must_not_be_scanned_as_a_successful_config(endpoint):
    _status, payload, headers, _error = read(b'{"error":{"password":"error-envelope-not-config"}}', endpoint)
    assert not payload.findings
    assert headers.get("x-redposture-discovery-error")


def test_closed_storage_row_emits_before_network_EOF_and_open_row_is_withheld():
    from redposture_core.clients.http_api import HttpResponse
    from redposture_core.modules.proxmox import discovery

    stream_proxmox_config_response = discovery.stream_proxmox_config_response
    import time

    emitted = []

    class Source:
        def request_stream(self, method, url, *, on_chunk, on_response, **kwargs):
            assert method == "GET" and kwargs["allow_cross_origin_redirects"] is False
            on_response(200, {})
            on_chunk(b'{"data":[{"options":"API_TOKEN=qa-closed-row-token","storage":"qa-one","type":"pbs"},')
            assert any(item["sample"] == "qa-closed-row-token" for item in emitted)
            on_chunk(b'{"password":"qa-open-row-must-not-emit"')
            assert not any(item["sample"] == "qa-open-row-must-not-emit" for item in emitted)
            return HttpResponse(status=200, body=b"", headers={})

    _status, payload, headers, _error = stream_proxmox_config_response(
        Source(),
        "http://qa.invalid/api2/json/storage",
        "/storage",
        headers={},
        timeout=1,
        deadline=time.monotonic() + 30,
        on_finding=emitted.append,
    )
    assert any(item["sample"] == "qa-closed-row-token" for item in payload.findings)
    assert not any(item["sample"] == "qa-open-row-must-not-emit" for item in payload.findings)
    assert headers.get("x-redposture-discovery-error")


def test_many_storage_rows_count_one_completed_API_response(monkeypatch):
    entries = [{"storage": "qa-" + str(i), "type": "dir"} for i in range(5)]
    record, _calls, _headers = audit(monkeypatch, overrides={"/storage": (200, {"data": entries})})
    source = next(x for x in record["discover_sources"] if x["id"] == "proxmox.global_storage_config")
    assert source["requested"] == source["read"] == 1
    assert source["complete"] is True


def test_bad_later_row_keeps_finding_but_not_completed_response_read(monkeypatch):
    entries = [{"storage": "qa-first", "type": "pbs", "options": "API_TOKEN=qa-prefix-kept-token"}, {}]
    record, _calls, _headers = audit(monkeypatch, overrides={"/storage": (200, {"data": entries})})
    source = next(x for x in record["discover_sources"] if x["id"] == "proxmox.global_storage_config")
    assert source["requested"] == 1 and source["read"] == 0 and source["complete"] is False
    assert any(f["sample"] == "qa-prefix-kept-token" for f in record["findings"])
    assert record["partial"] is True


@pytest.mark.parametrize("node_selected,vm_selected", [(True, False), (False, True), (True, True)])
def test_new_scope_flags_skip_global_sources_but_not_old_node_crawl(monkeypatch, node_selected, vm_selected):
    record, calls, _headers = audit(
        monkeypatch,
        scope={
            "_global_config_node_selected": node_selected,
            "_global_config_vm_selected": vm_selected,
        },
    )
    paths = [x[0] for x in calls]
    assert "/nodes" in paths
    assert not any(path == "/storage" or path.startswith("/access/domains") for path in paths)
    sources = {x["id"]: x for x in record["discover_sources"]}
    for name in ("global_storage_config", "realm_catalog", "realm_configs"):
        source = sources["proxmox." + name]
        assert source["requested"] == source["read"] == source["denied"] == 0
        assert source["complete"] is False and source["unsupported"] is False


@pytest.mark.parametrize(
    "node,vm,expected", [(None, None, (False, False)), ("qa-node", None, (True, False)), (None, 100, (False, True))]
)
def test_stage_propagates_only_boolean_new_scope_provenance(node, vm, expected):
    from types import SimpleNamespace

    from redposture_core.modules.proxmox import stage

    options = stage._build_proxmox_host_stage_options(SimpleNamespace(node=node, vm=vm))
    assert (options["_global_config_node_selected"], options["_global_config_vm_selected"]) == expected
    assert type(options["_global_config_node_selected"]) is bool
    assert type(options["_global_config_vm_selected"]) is bool
