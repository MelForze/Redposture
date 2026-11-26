"""One explicit API response retains its own actor, full body and source scope."""

from __future__ import annotations

import base64
import gzip
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.clients.http_api import HttpResponse
from redposture_core.discovery_values import iter_json_chunks
from redposture_core.modules.elastic import actions, endpoint, stage
from redposture_core.scheduler import NestedSchedulerCancelled
from redposture_core.stage_runtime import AuditCommandRunner, AuditCredentialRun


class Pool:
    def __init__(self, body=b'{"password":"manual-long-password"}', status=200, headers=None, error=None):
        self.body, self.status, self.headers, self.error = (
            body,
            status,
            headers or {"Content-Type": "application/json"},
            error,
        )
        self.calls = []
        self.closed = False

    def request_stream(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        assert kwargs["stream_response_body"] is True and kwargs["follow_redirects_enabled"] is False
        assert kwargs["allow_cross_origin_redirects"] is False
        for offset in range(0, len(self.body), 127):
            kwargs["on_chunk"](self.body[offset : offset + 127])
        return HttpResponse(self.status, b"", self.headers, error=self.error, truncated=bool(self.error))

    def close(self):
        self.closed = True


_POOL_QUEUE: list[Pool] = []


@pytest.fixture(autouse=True)
def _fresh_api_pool_constructor(monkeypatch):
    from redposture_core.clients import http_session

    original = http_session.HttpSessionPool

    class Factory:
        def __new__(cls, **kwargs):
            return _POOL_QUEUE.pop(0) if _POOL_QUEUE else original(**kwargs)

    monkeypatch.setattr(http_session, "HttpSessionPool", Factory)
    yield
    _POOL_QUEUE.clear()


def context(
    pool, *, product=None, username="reader", verdict=None, dump=True, discover=False, show=False, output="json"
):
    state = actions.ElasticLifecycleState()
    # The raw model is the newly constructed explicit-context pool. A real
    # supplied pool below instead models the older detection phase.
    state._panel_http = None if isinstance(pool, Pool) else pool
    if isinstance(pool, Pool):
        _POOL_QUEUE.append(pool)
    args = SimpleNamespace(
        endpoint="/manual?method=DELETE&dataSourceId=evil",
        timeout=1,
        ca_file=None,
        dump=dump,
        discover=discover,
        show_capabilities=show,
        output_format=output,
        discover_time=30,
        secure=False,
    )
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=9200,
        args=args,
        lifecycle_state=state,
        credential=AuditCredentialRun(
            username=username,
            password="own-password" if username else None,
            source="provided" if username else "anonymous",
        ),
        cancelled=lambda: False,
        debug_emit=None,
    )
    payload = {
        "host": "qa.invalid",
        "port": 9200,
        "scheme": "http",
        "is_elastic": True,
        "status": "auth_required",
        "auth_required": True,
        "vendor": "elasticsearch",
        "auth_valid": verdict,
        "provided_username": username,
        "effective_username": None,
        "identity_verified": verdict is True,
    }
    if product:
        payload.update(surface="ui", ui_product=product, is_ui=True, ui={"endpoint": "http://qa.invalid:9200/base"})
        payload["credential_state"] = "valid" if verdict is True else "invalid" if verdict is False else "unverified"
    return ctx, payload


@pytest.mark.parametrize("product", [None, "kibana", "opensearch_dashboards"])
@pytest.mark.parametrize("verdict", [None, False])
def test_manual_endpoint_uses_own_unverified_or_rejected_credentials_without_upgrading_identity(product, verdict):
    pool = Pool()
    ctx, payload = context(pool, product=product, verdict=verdict, discover=True)
    result = endpoint.collect_requested_api(ctx, payload)
    assert result["status"] == "auth_required" and result["auth_required"] is True and result["auth_valid"] is verdict
    assert result["effective_username"] is None
    assert result["endpoint_response"]["auth_context"] == (
        "provided_rejected" if verdict is False else "provided_unverified"
    )
    assert "".join(result["endpoint_response"]["body"].iter_text_chunks()) == '{"password":"manual-long-password"}'
    assert len(pool.calls) == 1
    method, url, options = pool.calls[0]
    assert options["headers"]["Authorization"] == "Basic " + base64.b64encode(b"reader:own-password").decode()
    if product:
        assert method == "POST" and urlsplit(url).path == "/base/api/console/proxy"
        query = parse_qs(urlsplit(url).query)
        assert query == {"path": ["/manual?method=DELETE&dataSourceId=evil"], "method": ["GET"]}
        assert options["body"] == b""
    else:
        assert method == "GET" and url == "http://qa.invalid:9200/manual?method=DELETE&dataSourceId=evil"
    encoded = "".join(iter_json_chunks(result))
    assert "manual-long-password" in encoded and "\x1b" not in encoded
    assert len(result["discover_findings"]) == 1
    assert set(result["discover_coverage"]["surfaces"]) == {"api_endpoint"}
    assert result["discover_coverage"]["scope"]["documents"] == "not_requested"


@pytest.mark.parametrize("status", [200, 403, 404, 429, 503, 302])
def test_complete_error_body_is_retained_and_denial_does_not_become_complete(status):
    pool = Pool(status=status)
    ctx, payload = context(pool, discover=True)
    result = endpoint.collect_requested_api(ctx, payload)
    assert len(pool.calls) == 1 and result["endpoint_response"]["http_status"] == status
    assert result["endpoint_response"]["body_complete"] is True
    assert len(result["discover_findings"]) == 1
    coverage = result["discover_coverage"]
    assert coverage["status"] == ("complete" if status == 200 else "partial")
    if status == 403:
        assert coverage["surfaces"]["api_endpoint"]["status"] == "denied"


@pytest.mark.parametrize("mode", ["plain", "gzip", "binary", "broken_json", "partial_text", "partial_json"])
def test_manual_decoding_never_scans_an_unfinished_secret(mode):
    raw = b"PASSWORD=complete-line-password\nPASSWORD=unfinished-secret"
    error = None
    headers = {"Content-Type": "text/plain"}
    if mode == "gzip":
        raw = gzip.compress(raw)
        headers["Content-Encoding"] = "gzip"
    elif mode == "binary":
        raw = b"\xff\x00\x80"
    elif mode == "broken_json":
        raw = b'{"password":"complete-json-password","broken":'
    elif mode == "partial_json":
        raw = b'{"password":"unfinished-secret'
        error = "connection reset"
        headers = {"Content-Type": "application/json"}
    elif mode == "partial_text":
        error = "connection reset"
    pool = Pool(raw, headers=headers, error=error)
    ctx, payload = context(pool, discover=True)
    result = endpoint.collect_requested_api(ctx, payload)
    values = [str(row["value"]) for row in result["discover_findings"]]
    if mode in {"partial_text", "partial_json"}:
        assert not any("unfinished-secret" in v for v in values)
    if mode == "partial_text":
        assert any("complete-line-password" in v for v in values)
    if mode == "binary":
        assert result["endpoint_response"]["body_encoding"] == "base64"
        assert "".join(result["endpoint_response"]["body"].iter_text_chunks()) == base64.b64encode(raw).decode()
        assert values == []
        assert result["discover_coverage"]["surfaces"]["api_endpoint"]["error_detail"]["type"] == "unsupported_encoding"
    if mode == "broken_json":
        assert any("complete-json-password" in v for v in values)
    assert len(pool.calls) == 1


@pytest.mark.parametrize("product", ["kibana", "opensearch_dashboards"])
@pytest.mark.parametrize("status", [200, 403, 429, 503, 302])
def test_ui_frontend_response_is_visible_as_raw_proxy_body_not_backend_permission(product, status):
    pool = Pool(b"<html>PASSWORD=frontend-only-secret</html>", status, {"Content-Type": "text/html"})
    ctx, payload = context(pool, product=product, discover=True, username=None)
    result = endpoint.collect_requested_api(ctx, payload)
    assert result["endpoint_response"]["scope"] == "UI Console proxy response"
    assert "proxy_error" in result["endpoint_response"]
    assert result["discover_findings"] == []
    assert result["discover_coverage"]["surfaces"]["api_endpoint"]["status"] == "unsupported"
    assert result["discover_coverage"]["surfaces"]["api_endpoint"]["error_detail"]["type"] == "proxy_unavailable"
    assert "Authorization" not in pool.calls[0][2]["headers"]
    assert result["auth_required"] is True


def test_dump_without_discovery_skips_json_parser_and_keeps_textfile_full(monkeypatch, tmp_path):
    def forbidden(*_a, **_k):
        raise AssertionError("dump-only must not build JSON object tree")

    monkeypatch.setattr(endpoint, "DiskJSONDocument", forbidden)
    raw = b"full API body " + b"x" * 200_000 + b" END"
    ctx, payload = context(Pool(raw, headers={"Content-Type": "text/plain"}), output="txt")
    result = endpoint.collect_requested_api(ctx, payload)
    path = Path(result["_stream_lines_file"])
    try:
        lines = path.read_text()
        assert json.dumps(raw.decode(), ensure_ascii=False) in lines
        assert "[!] Secret" not in lines and "Response=" in lines and "\x1b" not in lines
        assert "discover_findings" not in result
    finally:
        path.unlink(missing_ok=True)


def test_cancelled_or_closed_generation_never_reopens_pool_or_issues_request():
    pool = Pool()
    ctx, payload = context(pool)
    ctx.lifecycle_state._panel_http_closed = True
    with pytest.raises(NestedSchedulerCancelled):
        endpoint.collect_requested_api(ctx, payload)
    assert pool.calls == []


def test_proxy_frontend_denial_is_unknown_but_typed_backend_security_denial_remains_denied():
    assert endpoint._proxy_unavailable(HttpResponse(403, b'{"message":"Forbidden"}', {}))
    assert (
        endpoint._proxy_unavailable(HttpResponse(403, b'{"error":{"type":"security_exception","reason":"denied"}}', {}))
        is None
    )
    assert endpoint._proxy_unavailable(HttpResponse(429, b'{"error":{"type":"es_rejected_execution_exception"}}', {}))


def test_new_flags_do_not_change_default_deep_gate_or_old_options():
    args = SimpleNamespace()
    spec = stage.build_elastic_spec(args)
    assert spec.ui_data is None and spec.deep_gate is None and spec.fallback_to_anonymous_detect_record is True
    assert set(spec.host_stage_options) == {"show_endpoints", "show_plugins", "show_cluster", "show_users", "discover"}
    explicit = stage.build_elastic_spec(SimpleNamespace(endpoint="/manual", discover=True))
    assert explicit.ui_data is not None and explicit.deep_gate is not None
    assert explicit.host_stage_options["discover"] is False
    assert explicit.fallback_to_anonymous_detect_record is False
    assert (
        explicit.deep_gate(AuditRecord.from_mapping({"is_elastic": False, "status": "not_elastic"}, module="elastic"))[
            0
        ]
        is False
    )


def test_verified_capability_fields_are_reused_without_duplicate_probes(monkeypatch):
    pool = Pool()
    ctx, payload = context(pool, verdict=True, dump=False, show=True)
    ctx.args.endpoint = None
    payload.update(
        credential_resource_access_checked=True,
        credential_indices_access="allowed",
        credential_indices_count=0,
        credential_documents_access="denied",
        credential_cluster_access="allowed",
        credential_nodes_access="allowed",
        credential_nodes_count=2,
        credential_users_access="allowed",
        credential_users_count=None,
        credential_users_partial=True,
        credential_documents_scope={
            "kind": "visible_indices",
            "indices": ["only-owned"],
            "exhaustive_visible": False,
            "global_access_inferred": False,
        },
        credential_write_access="allowed",
        credential_delete_access="allowed",
        credential_probe_cleanup="complete",
    )

    def forbidden(*_a, **_k):
        raise AssertionError("completed owned probes must not run twice")

    monkeypatch.setattr(actions, "_probe_credential_resource_access", forbidden)
    monkeypatch.setattr(actions, "_probe_credential_write_delete_access", forbidden)
    result = endpoint.collect_requested_api(ctx, payload)
    cap = result["request_capabilities"]
    assert cap["auth_context"] == "verified" and cap["backend_identity_verified"] is True
    assert cap["resources"]["indices"] == {"access": "allowed", "count": 0}
    assert cap["resources"]["nodes"] == {"access": "allowed", "count": 2}
    assert cap["documents_scope"] == payload["credential_documents_scope"]
    assert cap["users_partial"] is True and cap["resources"]["users"] == {"access": "allowed", "count": None}
    assert cap["write"] == "allowed" and cap["delete"] == "allowed" and cap["cleanup"] == "complete"
    assert pool.calls == []


@pytest.mark.parametrize("product", [None, "kibana", "opensearch_dashboards"])
@pytest.mark.parametrize("verdict", [None, False, True])
def test_explicit_capabilities_measure_each_request_actor_without_upgrading_pair(product, verdict):
    calls = []

    class CapabilityPool(Pool):
        def request_once(self, method, url, **kwargs):
            if product:
                assert method == "POST"
                query = parse_qs(urlsplit(url).query)
                assert set(query) == {"path", "method"}
                path = query["path"][0]
                method = query["method"][0]
                assert kwargs["headers"]["kbn-xsrf" if product == "kibana" else "osd-xsrf"] == "redposture"
            else:
                path = urlsplit(url).path
            calls.append((method, path, dict(kwargs["headers"])))
            assert kwargs["headers"]["Authorization"] == "Basic " + base64.b64encode(b"reader:own-password").decode()
            value: Any
            if path.startswith("/_resolve/index/"):
                value = {"indices": [], "aliases": [], "data_streams": []}
            elif path.startswith("/_search"):
                value = {"hits": {"hits": []}}
            elif path == "/_cluster/health":
                value = {"cluster_name": "owned-fixture", "status": "green"}
            elif path.startswith("/_nodes"):
                value = {"nodes": {}}
            elif "/internalusers" in path or path == "/_security/user":
                value = {}
            elif path.startswith("/redposture-access-probe-"):
                assert method in {"PUT", "GET", "DELETE"}
                value = (
                    {"result": "created" if method == "PUT" else "deleted"}
                    if "/_doc/" in path
                    else {"acknowledged": True}
                )
            else:
                raise AssertionError((method, path))
            return HttpResponse(200, json.dumps(value).encode(), {"Content-Type": "application/json"})

    pool = CapabilityPool()
    ctx, payload = context(pool, product=product, verdict=verdict, dump=False, show=True)
    ctx.args.endpoint = None
    if product and verdict is True:
        payload["credential_state"] = "valid"
        payload["ui"]["session_authorization"] = "Basic " + base64.b64encode(b"reader:own-password").decode()
    result = endpoint.collect_requested_api(ctx, payload)
    cap = result["request_capabilities"]
    assert cap["auth_context"] == (
        "verified" if verdict is True else "provided_rejected" if verdict is False else "provided_unverified"
    )
    assert cap["backend_identity_verified"] is (verdict is True and product is None)
    assert cap["resources"]["indices"] == {"access": "allowed", "count": 0}
    assert cap["resources"]["nodes"] == {"access": "allowed", "count": 0}
    assert cap["resources"]["cluster"]["access"] == "allowed"
    assert cap["documents_scope"] == {
        "kind": "global_search",
        "indices": [],
        "catalogue_known": True,
        "exhaustive_visible": False,
        "global_access_inferred": False,
    }
    assert cap["write"] == "allowed" and cap["delete"] == "allowed" and cap["cleanup"] == "complete"
    assert result["auth_valid"] is verdict and result["effective_username"] is None
    assert "credential_write_access" not in result
    owned = [(m, p) for m, p, _h in calls if p.startswith("/redposture-access-probe-")]
    assert len([m for m, _p in owned if m == "PUT"]) == 2
    assert len([m for m, _p in owned if m == "DELETE"]) == 2
    assert len(set(p for _m, p in owned)) == 2


@pytest.mark.parametrize("product", ["kibana", "opensearch_dashboards"])
@pytest.mark.parametrize("front_error", [True, False])
def test_anonymous_capabilities_do_not_mistake_frontend_denial_for_backend_denial(product, front_error):
    class DeniedPool(Pool):
        def request_once(self, method, url, **kwargs):
            self.calls.append((method, url, kwargs))
            assert "Authorization" not in kwargs["headers"] and "Cookie" not in kwargs["headers"]
            return HttpResponse(
                403,
                b'{"message":"proxy forbidden"}'
                if front_error
                else b'{"error":{"type":"security_exception","reason":"actor denied"}}',
                {},
            )

    pool = DeniedPool()
    ctx, payload = context(pool, product=product, username=None, dump=False, show=True)
    ctx.args.endpoint = None
    result = endpoint.collect_requested_api(ctx, payload)
    cap = result["request_capabilities"]
    assert cap["auth_context"] == "anonymous" and cap["backend_identity_verified"] is False
    expected = "unknown" if front_error else "denied"
    assert cap["resources"]["indices"]["access"] == expected
    assert cap["resources"]["cluster"]["access"] == expected
    assert cap["write"] == "unknown" and cap["delete"] == "unknown"
    # A denied index creation does not prove document-write denial globally.
    assert all(item["count"] is None for item in cap["resources"].values())
    assert result["status"] == "auth_required" and result["auth_valid"] is None
    mutations = [
        parse_qs(urlsplit(url).query)
        for _m, url, _k in pool.calls
        if parse_qs(urlsplit(url).query)["method"][0] in {"PUT", "DELETE"}
    ]
    assert mutations and all(q["path"][0].startswith("/redposture-access-probe-") for q in mutations)


def test_manual_ui_refuses_cross_origin_request_credentials_before_io():
    pool = Pool()
    ctx, payload = context(pool, product="kibana")
    payload["ui"]["endpoint"] = "http://other.invalid:9200"
    with pytest.raises(ValueError, match="origin differs"):
        endpoint.collect_requested_api(ctx, payload)
    assert pool.calls == []


@pytest.mark.parametrize("second_valid", [False, True])
@pytest.mark.parametrize("legacy_inventory", [False, True])
def test_ui_manual_callback_uses_selected_accepted_actor_and_strips_private_session(
    monkeypatch, second_valid, legacy_inventory
):
    from redposture_core import web_panels

    reads = []

    class SessionPool(Pool):
        def __init__(self, **_kwargs):
            super().__init__()

        def request(self, method, url, **kwargs):
            auth = kwargs.get("headers", {}).get("Authorization", "")
            actor, password = (
                base64.b64decode(auth.removeprefix("Basic ")).decode().split(":", 1) if auth else (None, None)
            )
            path = urlsplit(url).path
            if path == "/api/security/v1/me":
                valid = password == "accepted" and (actor == "first" or second_valid)
                return HttpResponse(
                    200 if valid else 401,
                    json.dumps({"username": actor} if valid else {}).encode(),
                    {} if valid else {"www-authenticate": "Basic"},
                )
            if path == "/api/status":
                return HttpResponse(200, b'{"version":{"number":"8.15.0"}}', {})
            if path == "/api/console/proxy":
                assert actor == "first" and method == "POST"
                return HttpResponse(200, b'{"cluster_name":"owned","status":"green"}', {})
            raise AssertionError((method, url))

        request_once = request

        def request_stream(self, method, url, **kwargs):
            reads.append((method, url, dict(kwargs["headers"])))
            assert kwargs["headers"]["Authorization"] == "Basic " + base64.b64encode(b"first:accepted").decode()
            kwargs["on_chunk"](b'{"password":"selected-first-secret"}')
            return HttpResponse(200, b"", {"Content-Type": "application/json"})

    monkeypatch.setattr(web_panels, "HttpSessionPool", SessionPool)
    from redposture_core.clients import http_session

    monkeypatch.setattr(http_session, "HttpSessionPool", SessionPool)
    args = SimpleNamespace(
        timeout=1,
        debug=False,
        defcreds=True,
        endpoint="/manual",
        dump=True,
        output_format="json",
        cluster=legacy_inventory,
    )
    runner = AuditCommandRunner(args=args, spec=stage.build_elastic_spec(args), emit_line=lambda _line: None)
    state = actions.ElasticLifecycleState()
    detected = AuditRecord.from_mapping(
        {
            "host": "qa.invalid",
            "port": 5601,
            "status": "auth_required",
            "surface": "ui",
            "is_ui": True,
            "ui_product": "kibana",
            "credential_verification_status": "available",
            "ui": {"endpoint": "http://qa.invalid:5601", "auth_required": True},
        },
        module="elastic",
        service="elastic",
    )
    credentials = tuple(
        AuditCredentialRun(username=name, password="accepted", source="provided") for name in ("first", "second")
    )
    result = runner._run_deep_lifecycle("qa.invalid", 5601, None, detected, credentials, None, state).to_dict()
    assert result["provided_username"] == "first" and result["provided_credentials_ok"] is True
    assert result["endpoint_response"]["auth_context"] == "verified"
    if legacy_inventory:
        assert result["ui"]["inventory"]["cluster"]["records"]["cluster_name"] == "owned"
    assert len(reads) == 1 and not any(name.startswith("session_") for name in result["ui"])
    runner._close_panel_http(state)
    assert state._panel_http_closed is True and not getattr(state, "_ui_actor_sessions", None)


def test_preceding_detection_pool_cannot_override_explicit_api_tls_policy():
    from redposture_core.clients.http_session import HttpSessionPool

    old = HttpSessionPool(timeout=1, insecure=True)
    ctx, payload = context(old)
    ctx.args.secure = True
    with endpoint._request_pool(ctx, payload) as current:
        assert current is not old and current.insecure is False
        assert old._closed is True
    current.close()
    assert ctx.lifecycle_state._panel_http is current


def test_pool_created_after_cancel_is_closed_and_not_retained(monkeypatch):
    from redposture_core.clients import http_session

    made = []
    cancelled = [False]

    class CancellingPool(Pool):
        def __init__(self, **_kwargs):
            super().__init__()
            made.append(self)
            cancelled[0] = True

    monkeypatch.setattr(http_session, "HttpSessionPool", CancellingPool)
    ctx, payload = context(None)
    ctx.lifecycle_state = None
    ctx.cancelled = lambda: cancelled[0]
    with pytest.raises(NestedSchedulerCancelled):
        with endpoint._request_pool(ctx, payload):
            raise AssertionError("cancelled scope entered")
    assert len(made) == 1 and made[0].closed is True


@pytest.mark.parametrize("product", ["kibana", "opensearch_dashboards"])
def test_large_typed_backend_denial_keeps_its_permission_state_and_full_debug_cause(product):
    body = json.dumps(
        {"error": {"type": "security_exception", "reason": "denied " + "full-cause " * 3000}, "status": 403}
    ).encode()
    ctx, payload = context(Pool(body, status=403), product=product, discover=True)
    debug = []
    ctx.debug_emit = debug.append
    result = endpoint.collect_requested_api(ctx, payload)
    assert "proxy_error" not in result["endpoint_response"]
    assert result["discover_coverage"]["surfaces"]["api_endpoint"]["status"] == "denied"
    assert "denied " + "full-cause " * 3000 in "".join(debug)


@pytest.mark.parametrize("fault", ["cancel", "deadline"])
def test_incomplete_text_prefix_second_copy_pass_observes_stop_and_closes_owned_copy(monkeypatch, fault):
    from typing import cast

    from redposture_core.discovery_values import DiskBackedText

    made = []
    stopped = [False]
    now = [0.0]

    class Copy(DiskBackedText):
        def __init__(self):
            super().__init__()
            made.append(self)

    class Source:
        reads = 0

        def iter_text_chunks(self):
            self.reads += 1
            if self.reads == 2:
                stopped[0] = True
                now[0] = 2.0
            yield "PASSWORD=full-line-secret\nunfinished"

    monkeypatch.setattr(endpoint, "DiskBackedText", Copy)
    monkeypatch.setattr(endpoint.time, "monotonic", lambda: now[0])
    ctx = SimpleNamespace(cancelled=lambda: stopped[0] and fault == "cancel", lifecycle_state=None)
    with pytest.raises(NestedSchedulerCancelled if fault == "cancel" else TimeoutError):
        endpoint._complete_text_prefix(cast(DiskBackedText, Source()), ctx, 1.0)
    assert len(made) == 1
    with pytest.raises(RuntimeError, match="closed"):
        list(made[0].iter_text_chunks())


@pytest.mark.parametrize("product", [None, "kibana", "opensearch_dashboards"])
def test_explicit_api_key_context_preserves_its_verdict_and_never_becomes_anonymous(product):

    pool = Pool()
    ctx, payload = context(pool, product=product, username=None)
    ctx.credential = AuditCredentialRun(token="owned-api-key-token", source="token")
    payload["auth_valid"] = None
    if product:
        payload["credential_state"] = "unverified"
    result = endpoint.collect_requested_api(ctx, payload)
    assert pool.calls[0][2]["headers"]["Authorization"] == "ApiKey owned-api-key-token"
    assert result["endpoint_response"]["auth_context"] == "provided_unverified"
    assert result["auth_valid"] is None and result["effective_username"] is None


def test_dump_and_full_error_debug_escape_control_bytes_without_losing_values():
    body = b"\x1b[31mcomplete\x00error\nsecond line"
    pool = Pool(body, status=503, headers={"Content-Type": "text/plain"})
    ctx, payload = context(pool)
    debug = []
    ctx.debug_emit = debug.append
    result = endpoint.collect_requested_api(ctx, payload)
    saved = "".join(iter_json_chunks(result))
    assert "\x1b" not in saved + "".join(debug)
    assert json.loads(saved)["endpoint_response"]["body"] == body.decode()
    assert "\\u001b" in saved and "\\u0000" in saved
    assert body.decode() in json.loads(debug[-1].split(": ", 1)[1])
