"""Selected Harbor integration configuration and public output evidence."""

from __future__ import annotations

import base64
import json
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.cli_args import parse_args
from redposture_core.clients.http_api import HttpResponse
from redposture_core.data_discovery import render_discovery
from redposture_core.discovery_values import iter_json_chunks
from redposture_core.modules.registry import actions, stage
from redposture_core.modules.registry import policy as registry_policy
from redposture_core.scheduler import NestedSchedulerCancelled
from redposture_core.stage_runtime import LineOutputSink, render_record_with_module
from redposture_core.storage_discovery import DiscoveryCollector, discover_registry_sources

HEADER = "qa-owned-opaque-webhook-secret!47"
ENDPOINT = "https://listener.invalid/hook"
PROJECT = "/api/v2.0/projects/qa"
CAT = PROJECT + "/webhook/policies?page_size=100&page=1"
DETAIL = PROJECT + "/webhook/policies/11"
REASON = "ownedHarborcancel-" + ("full-reason-" * 40) + "END"


class Streamed:
    def __init__(self, body):
        self.body = body


def policy(**overrides):
    p = {
        "id": 11,
        "project_id": 7,
        "name": "owned-policy",
        "description": "owned webhook",
        "enabled": False,
        "event_types": ["PUSH_ARTIFACT"],
        "creator": "qa",
        "targets": [
            {
                "type": "http",
                "address": ENDPOINT,
                "auth_header": HEADER,
                "skip_cert_verify": False,
                "payload_format": "Default",
            }
        ],
    }
    p.update(overrides)
    return p


def setup(
    monkeypatch, routes, *, image="qa/app:latest", username="qa-user", password="qa-pass", anonymous=False, cancel=None
):
    calls = []
    repo = image.rsplit(":", 1)[0] if image else "qa/app"

    def response(path):
        value: Any
        if path == cancel:
            raise NestedSchedulerCancelled(REASON)
        if path in routes:
            value = routes[path]
        elif path == PROJECT:
            value = {"project_id": 7, "name": "qa", "metadata": {"public": "false"}}
        elif path == "/api/v2.0/projects?page_size=100&page=1":
            value = [{"project_id": 7, "name": "qa"}]
        elif path == PROJECT + "/repositories?page_size=100&page=1":
            value = [{"name": "qa/app"}]
        elif path == f"/v2/{repo}/tags/list?n=100":
            value = {"tags": ["latest"]}
        elif path == f"/v2/{repo}/manifests/latest":
            value = {"config": {"digest": "sha256:cfg"}, "layers": []}
        elif path == f"/v2/{repo}/blobs/sha256:cfg":
            value = {"architecture": "amd64", "config": {"Env": []}}
        elif path == "/v2/_catalog?n=100":
            value = {"repositories": ["qa/app"]}
        else:
            raise AssertionError("Unexpected/global/external/mutating route " + path)
        return value if isinstance(value, tuple) else (200, value)

    def check_headers(headers):
        expected = {} if anonymous else actions._auth_headers(username, password, None)
        assert headers.get("Authorization") == expected.get("Authorization")

    def request(host, port, method, path, timeout, **kwargs):
        assert (host, port, method) == ("qa.invalid", 80, "GET")
        headers = dict(kwargs.get("headers") or {})
        check_headers(headers)
        calls.append({"method": method, "path": path, "headers": headers})
        status, value = response(path)
        assert not isinstance(value, Streamed), (
            "New integration routes must stream once directly, not boundedGET followed by replay"
        )
        return status, value if isinstance(value, bytes) else json.dumps(value).encode(), {}, None

    monkeypatch.setattr(actions, "_http_request", request)

    class Pool:
        def request_stream(self, method, url, *, on_response, on_chunk, **kwargs):
            from urllib.parse import urlsplit

            parsed = urlsplit(url)
            path = parsed.path + ("?" + parsed.query if parsed.query else "")
            assert method == "GET" and parsed.hostname == "qa.invalid" and (parsed.port or 80) == 80
            headers = dict(kwargs["headers"])
            check_headers(headers)
            calls.append({"method": method, "path": path, "headers": headers, "streamed": True, "url": url})
            status, value = response(path)
            partial = isinstance(value, Streamed)
            raw = value.body if partial else value if isinstance(value, bytes) else json.dumps(value).encode()
            on_response(status, {"content-type": "application/json"})
            for offset in range(0, len(raw), 65536):
                on_chunk(raw[offset : offset + 65536])
            return HttpResponse(status, b"", {}, error="read timeout" if partial else None, truncated=partial)

        def close(self):
            pass

    state = actions.RegistryLifecycleState(http=Pool(), scheme="http", host="qa.invalid", port=80, origin_resolved=True)

    argv = ["harbor", "-t", "http://qa.invalid:80", "--discover", "--no-color"]
    if image:
        argv += ["--image", image]
    if not anonymous:
        argv += ["-u", username, "-p", password]
    args = parse_args(argv)
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=80,
        args=args,
        credential=SimpleNamespace(
            username=None if anonymous else username, password=None if anonymous else password, token=None
        ),
        cancelled=lambda: False,
        target=SimpleNamespace(scheme="http", path=""),
        lifecycle_state=state,
    )
    record = {
        "host": ctx.host,
        "port": 80,
        "is_registry": True,
        "is_harbor": True,
        "status": "open_no_auth" if anonymous else "valid_credentials",
        "provided_credentials_ok": None if anonymous else True,
    }
    return ctx, record, calls


def run(monkeypatch, routes, **kwargs):
    ctx, record, calls = setup(monkeypatch, routes, **kwargs)
    c = DiscoveryCollector("harbor", ctx, record)
    discover_registry_sources(ctx, record, c, "harbor")
    return c.result(), calls, record


def src(result, name):
    return next(r for r in result["sources"] if r["id"] == "harbor." + name)


def test_selected_project_visible_list_configuration_keeps_exact_header_actor_place(monkeypatch):
    result, calls, prior = run(monkeypatch, {CAT: [policy()]})
    found = [f for f in result["findings"] if f["value"] == HEADER]
    assert len(found) == 1
    assert found[0]["object_path"] == "$.harbor/project/qa/webhook/11.targets[0].auth_header"
    loc = found[0]["locations"][0]
    assert loc["project_id"] == 7 and loc["policy_id"] == 11 and loc["object"] == PROJECT + "/webhook/policies"
    assert src(result, "webhook_policies")["read"] == 1 and src(result, "webhook_policies")["complete"] is True
    assert not any(
        "/registries" in c["path"] or "listener.invalid" in c["path"] or "/executions" in c["path"] for c in calls
    )
    assert prior["provided_credentials_ok"] is True


def test_maintainer_list_full_model_is_not_discarded_by_unneeded_denied_detail(monkeypatch):
    result, calls, _ = run(
        monkeypatch, {CAT: [policy()], DETAIL: (403, {"errors": [{"message": "detail read denied"}]})}
    )
    assert any(f["value"] == HEADER for f in result["findings"])
    assert not any(c["path"] == DETAIL for c in calls), (
        "LIST and GET use identical pinned serializer; do not add duplicate detail request"
    )
    assert src(result, "webhook_policies")["complete"] is True


@pytest.mark.parametrize("header", ["*****", "Bearer *****", "Basic *****"])
def test_masked_auth_header_is_not_a_recovered_secret_or_authentication_proof(monkeypatch, header):
    p = policy(targets=[{"type": "http", "address": ENDPOINT, "auth_header": header, "skip_cert_verify": False}])
    result, _, prior = run(monkeypatch, {CAT: [p]})
    assert not result["findings"]
    assert prior["provided_credentials_ok"] is True
    assert src(result, "webhook_policies")["read"] == 1 and src(result, "webhook_policies")["complete"] is True
    assert any("server_redacted" in reason for reason in result["partial_reasons"])


def test_optional_omitted_auth_header_is_not_missing_permission_or_redaction(monkeypatch):
    result, _, _ = run(
        monkeypatch, {CAT: [policy(targets=[{"type": "http", "address": ENDPOINT, "skip_cert_verify": False}])]}
    )
    assert not result["findings"]
    assert src(result, "webhook_policies")["complete"] is True
    assert not any("redacted" in x or "denied" in x for x in result["partial_reasons"])


def test_visible_empty_catalog_does_not_invent_policy_reads(monkeypatch):
    result, calls, _ = run(monkeypatch, {CAT: []})
    assert not result["findings"]
    assert src(result, "webhook_catalog")["read"] == 0 and src(result, "webhook_catalog")["complete"] is True
    assert src(result, "webhook_policies")["requested"] == 0 and src(result, "webhook_policies")["read"] == 0
    assert not any(c["path"] == DETAIL for c in calls)


@pytest.mark.parametrize("status", [401, 403, 404, 429, 500, 503])
def test_catalog_fault_does_not_scan_error_body_or_reject_current_actor(monkeypatch, status):
    result, _, prior = run(monkeypatch, {CAT: (status, {"password": "not-a-config-value!42"})})
    row = src(result, "webhook_catalog")
    assert row["complete"] is False and row["read"] == 0 and row["denied"] == int(status in {401, 403})
    assert not any(f["value"] == "not-a-config-value!42" for f in result["findings"])
    assert prior["provided_credentials_ok"] is True


@pytest.mark.parametrize("foreign", [{"id": True}, {"project_id": 8}])
def test_foreign_or_boolean_policy_identity_does_not_publish_target_value(monkeypatch, foreign):
    result, _, _ = run(monkeypatch, {CAT: [policy(**foreign)]})
    assert not any(f["value"] == HEADER for f in result["findings"])
    assert src(result, "webhook_policies")["read"] == 0 and src(result, "webhook_policies")["complete"] is False


def test_one_invalid_list_object_does_not_drop_prior_valid_policy(monkeypatch):
    result, _, _ = run(monkeypatch, {CAT: [policy(), {"id": 12, "project_id": 7, "targets": "not-list"}]})
    assert any(f["value"] == HEADER for f in result["findings"])
    assert src(result, "webhook_policies")["read"] == 1 and src(result, "webhook_policies")["complete"] is False


def test_disabled_policy_is_still_configuration_to_scan(monkeypatch):
    result, _, _ = run(monkeypatch, {CAT: [policy(enabled=False)]})
    assert any(f["value"] == HEADER for f in result["findings"])


def test_distinct_actors_do_not_share_remote_policy_response(monkeypatch):
    a, _, _ = run(monkeypatch, {CAT: [policy()]}, username="owner", password="owner-pass")
    b, calls, _ = run(
        monkeypatch, {CAT: (403, {"password": "forbidden-body!42"})}, username="guest", password="guest-pass"
    )
    assert any(f["value"] == HEADER for f in a["findings"])
    assert not b["findings"]
    assert src(b, "webhook_catalog")["denied"] == 1
    assert all(
        c["headers"].get("Authorization") == "Basic " + base64.b64encode(b"guest:guest-pass").decode() for c in calls
    )


@pytest.mark.parametrize("fmt", ["json", "txt"])
def test_configured_data_hook_keeps_completed_config_on_later_oci_cancel(monkeypatch, tmp_path, fmt):
    ctx, prior, calls = setup(monkeypatch, {CAT: [policy()]}, cancel="/v2/qa/app/manifests/latest")
    monkeypatch.setattr(actions, "collect_registry_data", lambda _ctx, _record, _options: dict(prior))
    spec = stage.build_registry_spec(ctx.args, product="harbor")
    assert spec.data is not None
    out = spec.data(ctx, AuditRecord.from_mapping(prior, module="harbor"))
    data = out.to_dict()
    assert data["content_discovery"]["status"] == "partial" and data["cancelled"] is True and REASON in data["error"]
    assert data["provided_credentials_ok"] is True
    assert any(f["value"] == HEADER for f in data["content_discovery"]["findings"])
    assert calls[-1]["path"] == "/v2/qa/app/manifests/latest"
    path = tmp_path / ("saved." + fmt)
    sink = LineOutputSink(str(path), lambda _line: None)
    sink.prepare()
    try:
        if fmt == "json":
            import contextlib
            import io

            with contextlib.redirect_stdout(io.StringIO()):
                sink.emit_json_chunks(iter_json_chunks(data))
        else:
            sink.emit_many(render_record_with_module(spec.render_module, out, "txt", debug=True))
            sink.emit_many(render_discovery("harbor", data))
    finally:
        sink.close()
    text = path.read_text()
    assert HEADER in text and "\x1b" not in text


def test_streamed_closed_policy_prefix_survives_later_catalog_truncation(monkeypatch):
    wire = json.dumps([policy()]).encode()[:-1] + b',{"id":12,"project_id":7,"targets":[{"auth_header":"unfinished'
    result, calls, _ = run(monkeypatch, {CAT: Streamed(wire)})
    assert any(f["value"] == HEADER for f in result["findings"])
    assert src(result, "webhook_catalog")["complete"] is False and src(result, "webhook_policies")["complete"] is False
    assert (
        sum(c["path"] == CAT for c in calls) == 1
        and sum(c["path"] == CAT and bool(c.get("streamed")) for c in calls) == 1
    )


def test_unfinished_first_target_auth_header_is_not_repaired_into_finding(monkeypatch):
    wire = b'[{"id":11,"project_id":7,"name":"owned","targets":[{"type":"http","address":"https://listener.invalid/hook","auth_header":"NEVER-CLOSED-CANDIDATE'
    result, _, _ = run(monkeypatch, {CAT: Streamed(wire)})
    assert not result["findings"] and src(result, "webhook_policies")["read"] == 0
    assert src(result, "webhook_policies")["complete"] is False


def test_unscoped_remote_registry_config_does_not_recover_mask_or_username_as_secret(monkeypatch):
    remote = "/api/v2.0/registries?page_size=100&page=1"
    value = {
        "id": 41,
        "name": "owned-mirror",
        "description": "password=visible-config-only!42",
        "url": "https://remote.invalid",
        "type": "harbor",
        "credential": {"type": "basic", "access_key": "plain-registry-username", "access_secret": "*****"},
        "insecure": False,
    }
    result, calls, prior = run(monkeypatch, {CAT: [], remote: [value]}, image="")
    assert any(f["value"] == "visible-config-only!42" for f in result["findings"])
    assert not any(
        f["value"] in {"*****", "plain-registry-username"} or isinstance(f["value"], dict) for f in result["findings"]
    )
    row = src(result, "remote_registry_config")
    assert row["read"] == 1 and row["complete"] is True
    assert any("server_redacted" in r for r in result["partial_reasons"])
    assert not any(
        "/registries/41" in c["path"] or "remote.invalid" in c["path"] or "/ping" in c["path"] for c in calls
    )
    assert prior["provided_credentials_ok"] is True


@pytest.mark.parametrize("selector", ["image", "repository", "repository_tag"])
def test_existing_content_selectors_never_widen_into_global_remote_registries(monkeypatch, selector):
    ctx, prior, calls = setup(monkeypatch, {CAT: [policy()]}, image="")
    ctx.args.image = "qa/app:latest" if selector == "image" else None
    ctx.args.repository = "qa/app" if selector in {"repository", "repository_tag"} else None
    ctx.args.tag = "latest" if selector == "repository_tag" else None
    assert (
        registry_policy.validate_args(ctx.args, SimpleNamespace(error=lambda _message: None), product="harbor") is None
    )
    c = DiscoveryCollector("harbor", ctx, prior)
    discover_registry_sources(ctx, prior, c, "harbor")
    result = c.result()
    assert any(f["value"] == HEADER for f in result["findings"])
    assert not any("/api/v2.0/registries" in call["path"] for call in calls)
    assert (
        src(result, "remote_registry_catalog")["requested"] == 0
        and src(result, "remote_registry_config")["requested"] == 0
    )


def test_anonymous_webhook_denial_does_not_borrow_authenticated_actor_or_hide_public_oci(monkeypatch):
    result, calls, prior = run(monkeypatch, {CAT: (403, {"password": "forbidden-policy!42"})}, anonymous=True)
    assert src(result, "webhook_catalog")["denied"] == 1 and src(result, "webhook_catalog")["read"] == 0
    assert src(result, "oci_config")["read"] == 1 and prior["provided_credentials_ok"] is None
    assert not result["findings"] and all("Authorization" not in call["headers"] for call in calls)


@pytest.mark.parametrize("status", [401, 403])
def test_unscoped_remote_registry_denial_never_rejects_valid_project_actor(monkeypatch, status):
    result, _, prior = run(
        monkeypatch,
        {CAT: [], "/api/v2.0/registries?page_size=100&page=1": (status, {"password": "not-config-body!42"})},
        image="",
    )
    row = src(result, "remote_registry_catalog")
    assert row["read"] == 0 and row["denied"] == 1 and row["complete"] is False
    assert not result["findings"] and prior["provided_credentials_ok"] is True


def test_numeric_project_name_is_never_interpreted_as_another_project_id(monkeypatch):
    project = "/api/v2.0/projects/123"
    catalog = project + "/webhook/policies?page_size=100&page=1"
    routes = {
        project: {"project_id": 7, "name": "123", "metadata": {"public": "false"}},
        catalog: [policy()],
        "/api/v2.0/projects/7/webhook/policies?page_size=100&page=1": [policy()],
    }
    result, calls, _ = run(monkeypatch, routes, image="123/app:latest")
    assert any(f["value"] == HEADER and "project/123/webhook/11" in f["object_path"] for f in result["findings"])
    named = [c for c in calls if c["path"] == project or c["path"].startswith(project + "/")]
    assert named and all(
        str(c["headers"].get("X-Is-Resource-Name", c["headers"].get("x-is-resource-name", ""))).lower() == "true"
        for c in named
    )
    assert not any(
        c["path"].startswith("/api/v2.0/projects/123/repositories") or "/api/v2.0/registries" in c["path"]
        for c in calls
    )
    numbered = [c for c in calls if c["path"].startswith("/api/v2.0/projects/7/")]
    assert all(
        c["path"] == "/api/v2.0/projects/7/webhook/policies?page_size=100&page=1"
        and str(c["headers"].get("X-Is-Resource-Name", c["headers"].get("x-is-resource-name", "false"))).lower()
        == "false"
        for c in numbered
    )
