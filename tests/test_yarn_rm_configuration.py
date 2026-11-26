"""Static draft: actual YARN data hook with only its HTTP pool controlled.

UNEXECUTED until root grants the exclusive test lease. No server is needed.
"""

from __future__ import annotations

import copy
import json
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.clients.scoped_http import HttpLifecycleState
from redposture_core.discovery_values import DiskBackedText
from redposture_core.modules.yarn import actions, stage
from redposture_core.scheduler import NestedSchedulerCancelled

SOURCE = "yarn.exposed_rm_configuration"
BASE = "https://qa.invalid:8088/proxy"
SECRET = "owned-rm-config-secret!42"


def prop(key: Any = "qa.notes", value: Any = "password=" + SECRET, **changes: Any) -> dict[str, Any]:
    return {"key": key, "value": value, "isFinal": False, "resource": "yarn-site.xml", **changes}


class Pool:
    def __init__(
        self, body: bytes, *, status: int = 200, apps_status: int = 200, chunks: list[bytes] | None = None
    ) -> None:
        self.body = body
        self.status = status
        self.apps_status = apps_status
        self.chunks = chunks
        self.calls: list[dict[str, Any]] = []
        self.after_chunk: Any = None
        self.before_body: Any = None
        self.error: str | None = None
        self.truncated = False
        self.closed = False

    def request(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
        path = urlsplit(url).path
        self.calls.append({"method": method, "url": url, "stream": False, **kwargs})
        assert not path.endswith("/conf"), "new configuration path cannot capped-GET then replay"
        assert path == "/proxy/ws/v1/cluster/apps", path
        return HttpResponse(self.apps_status, b'{"apps":null}', {"Content-Type": "application/json"})

    def request_stream(self, method: str, url: str, *, on_response: Any, on_chunk: Any, **kwargs: Any) -> HttpResponse:
        self.calls.append({"method": method, "url": url, "stream": True, **kwargs})
        assert method == "GET" and url == BASE + "/conf"
        assert kwargs["headers"]["Accept"] == "application/json"
        assert kwargs["allow_cross_origin_redirects"] is False
        assert kwargs["follow_redirects_enabled"] is False
        try:
            on_response(self.status, {"Content-Type": "application/json"})
            if self.before_body is not None:
                self.before_body()
            for chunk in self.chunks if self.chunks is not None else [self.body]:
                on_chunk(chunk)
                if self.after_chunk is not None:
                    self.after_chunk()
        except Exception:
            # Real request_stream normalizes callback exceptions; the local
            # reader must retain original cancellation ownership separately.
            return HttpResponse(self.status, b"", {}, error="normalized callback error", truncated=True)
        return HttpResponse(self.status, b"", {}, error=self.error, truncated=self.truncated)

    def close(self) -> None:
        self.closed = True


def setup(payload: Any = None, **pool_args: Any) -> tuple[Any, dict[str, Any], Pool]:
    body = json.dumps({"properties": [prop()]} if payload is None else payload).encode()
    pool = Pool(body, **pool_args)
    args = SimpleNamespace(
        timeout=1,
        retries=0,
        discover=True,
        discover_time=30,
        probe_submit=False,
        execute=None,
        show_apps=False,
        show_nodes=False,
        show_metrics=False,
    )
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=8088,
        args=args,
        credential=None,
        lifecycle_state=HttpLifecycleState(pool),
        target=SimpleNamespace(scheme="https", path="/proxy", host="qa.invalid", port=8088),
        debug_emit=lambda _message: None,
    )
    prior = {
        "host": ctx.host,
        "port": ctx.port,
        "is_yarn": True,
        "api_endpoint": BASE,
        "status": "open_no_auth",
        "anonymous_access": True,
        "auth_required": False,
    }
    return ctx, prior, pool


def source(result: dict[str, Any]) -> dict[str, Any]:
    return next(row for row in result["content_discovery"]["sources"] if row["id"] == SOURCE)


def plain(value: Any) -> Any:
    return "".join(value.iter_text_chunks()) if isinstance(value, DiskBackedText) else value


def test_actual_data_hook_reads_conf_once_on_confirmed_mount_without_actor_changes() -> None:
    ctx, prior, pool = setup()
    old = copy.deepcopy(prior)
    result = actions.data_record(ctx, prior)
    assert prior == old and all(
        result[k] == prior[k] for k in ("status", "auth_required", "anonymous_access", "is_yarn")
    )
    assert [c["url"] for c in pool.calls if c["stream"]] == [BASE + "/conf"]
    assert all(c["method"] == "GET" for c in pool.calls)
    assert source(result)["read"] == 1 and source(result)["complete"] is True
    (finding,) = result["content_discovery"]["findings"]
    assert finding["value"] == SECRET
    assert finding["object_path"] == "$.rm_configuration.properties[0].value"
    loc = finding["locations"][0]
    assert loc["object"] == "/conf" and loc["property_key"] == "qa.notes" and loc["property_index"] == 0


@pytest.mark.parametrize("change", ["no_discover", "unconfirmed"])
def test_no_ordinary_or_unconfirmed_configuration_request(change: str) -> None:
    ctx, prior, pool = setup()
    if change == "no_discover":
        ctx.args.discover = False
    else:
        prior["is_yarn"] = False
    actions.data_record(ctx, prior)
    assert not any(c["url"].endswith("/conf") for c in pool.calls)


def test_valid_empty_configuration_is_complete_read_zero() -> None:
    ctx, prior, _pool = setup({"properties": []})
    result = actions.data_record(ctx, prior)
    assert source(result)["read"] == 0 and source(result)["complete"] is True


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"properties": None},
        {"properties": {}},
        {"conf": {"property": [{"name": "password", "value": SECRET, "source": "job.xml"}]}},
        {"RemoteException": {"message": "password=" + SECRET}},
    ],
)
def test_wrong_http200_root_is_not_configuration_or_service_proof(payload: Any) -> None:
    ctx, prior, _pool = setup(payload)
    result = actions.data_record(ctx, prior)
    assert source(result)["read"] == 0 and source(result)["complete"] is False
    assert not result["content_discovery"]["findings"]
    assert result["is_yarn"] is True and result["auth_required"] is False


@pytest.mark.parametrize(
    "changes", [{"isFinal": "false"}, {"isFinal": 0}, {"resource": []}, {"key": False}, {"value": {}}]
)
def test_malformed_closed_property_is_not_a_validated_read(changes: dict[str, Any]) -> None:
    ctx, prior, _pool = setup({"properties": [prop(**changes)]})
    result = actions.data_record(ctx, prior)
    assert source(result)["read"] == 0 and source(result)["complete"] is False
    assert not result["content_discovery"]["findings"]


@pytest.mark.parametrize(
    "status,denied,unsupported", [(401, 1, False), (403, 1, False), (429, 0, False), (503, 0, False), (404, 0, True)]
)
def test_http_outcome_remains_operation_scoped(status: int, denied: int, unsupported: bool) -> None:
    ctx, prior, _pool = setup(status=status)
    result = actions.data_record(ctx, prior)
    current = source(result)
    assert current["read"] == 0 and current["complete"] is False
    assert current["denied"] == denied and current["unsupported"] is unsupported
    assert not result["content_discovery"]["findings"] and result["status"] == prior["status"]


def test_config_denial_does_not_make_completed_application_source_partial() -> None:
    ctx, prior, _pool = setup(status=403)
    result = actions.data_record(ctx, prior)
    assert result["app_discovery_partial"] is False
    assert source(result)["denied"] == 1


def test_public_conf_does_not_change_auth_required_on_application_api() -> None:
    ctx, prior, _pool = setup(apps_status=403)
    prior.update(status="auth_required", auth_required=True, anonymous_access=False)
    result = actions.data_record(ctx, prior)
    assert source(result)["read"] == 1 and source(result)["complete"] is True
    assert (
        result["status"] == "auth_required" and result["auth_required"] is True and result["anonymous_access"] is False
    )


def test_key_is_authoritative_even_with_unrelated_name_metadata() -> None:
    ctx, prior, _pool = setup({"properties": [prop(key="qa.label", value="ordinary-low-entropy", name="password")]})
    result = actions.data_record(ctx, prior)
    assert source(result)["read"] == 1 and not result["content_discovery"]["findings"]


def test_closed_prefix_survives_truncated_next_property_without_open_value() -> None:
    ctx, prior, pool = setup()
    pool.body = b'{"properties":[' + json.dumps(prop()).encode() + b',{"key":"password","value":"unfinished'
    pool.truncated = True
    result = actions.data_record(ctx, prior)
    assert source(result)["read"] == 1 and source(result)["complete"] is False
    assert {plain(f["value"]) for f in result["content_discovery"]["findings"]} == {SECRET}


def test_server_redacted_row_is_not_recovered_secret_or_credential_denial() -> None:
    ctx, prior, _pool = setup({"properties": [prop(key="fs.s3a.secret.key", value="<redacted>")]})
    result = actions.data_record(ctx, prior)
    assert source(result)["read"] == 1 and source(result)["complete"] is True and source(result)["denied"] == 0
    assert not result["content_discovery"]["findings"] and result["status"] == prior["status"]
    # Proposed visibility policy; root must approve before this becomes an oracle.
    assert any("server_redacted" in r for r in result["content_discovery"]["partial_reasons"])


def test_long_value_keeps_full_secret_and_physical_value_path() -> None:
    secret = "Qa9-owned-config-" * 10000
    ctx, prior, _pool = setup({"properties": [prop(key="password", value=secret)]})
    result = actions.data_record(ctx, prior)
    finding = next(iter(result["content_discovery"]["findings"]))
    assert plain(finding["value"]) == secret
    assert finding["object_path"] == "$.rm_configuration.properties[0].value"


@pytest.mark.parametrize("fmt", ["txt", "json"])
def test_actual_stage_keeps_config_prefix_then_stops_allocation_and_execution(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any, fmt: str
) -> None:
    ctx, prior, pool = setup()
    ctx.args.probe_submit = True
    ctx.args.execute = "unused-owned-control"
    cancelled = False
    ctx.cancelled = lambda: cancelled
    first = b'{"properties":[' + json.dumps(prop()).encode()
    pool.chunks = [first, b',{"key":"password","value":"later"}]}']

    def stop() -> None:
        nonlocal cancelled
        cancelled = True

    pool.after_chunk = stop

    def forbidden(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("no execute call may follow discovery cancellation")

    monkeypatch.setattr(stage.execution, "collect", forbidden)
    result = stage._data_record(ctx, prior)
    assert result["cancelled"] is True and result["partial"] is True
    assert SECRET in {plain(f["value"]) for f in result["content_discovery"]["findings"]}
    assert all(c["method"] == "GET" for c in pool.calls)
    assert not any("new-application" in c["url"] for c in pool.calls)
    from redposture_core.data_discovery import render_discovery
    from redposture_core.discovery_values import iter_json_chunks
    from redposture_core.stage_runtime import LineOutputSink

    path = tmp_path / ("cancelled." + fmt)
    sink = LineOutputSink(str(path), lambda _line: None)
    sink.prepare()
    try:
        if fmt == "json":
            sink.emit_json_chunks(iter_json_chunks(result))
        else:
            sink.emit_many(render_discovery("yarn", result))
    finally:
        sink.close()
    saved = path.read_text()
    assert SECRET in saved and "\x1b" not in saved
    if fmt == "json":
        assert json.loads(saved)["cancelled"] is True


def test_returned_null_is_not_empty_plaintext_redaction_or_denial() -> None:
    ctx, prior, _pool = setup({"properties": [prop(value=None)]})
    result = actions.data_record(ctx, prior)
    assert source(result)["read"] == 1 and source(result)["complete"] is True and source(result)["denied"] == 0
    assert not result["content_discovery"]["findings"]
    assert not any("server_redacted" in x for x in result["content_discovery"]["partial_reasons"])


def test_missing_value_is_malformed_instead_of_returned_null() -> None:
    row = prop()
    del row["value"]
    ctx, prior, _pool = setup({"properties": [row]})
    result = actions.data_record(ctx, prior)
    assert source(result)["read"] == 0 and source(result)["complete"] is False
    assert not result["content_discovery"]["findings"]


def test_long_key_uses_semantic_hint_without_stringifying_disk_label(monkeypatch: pytest.MonkeyPatch) -> None:
    key = "qa_scope_" * 10000 + "password"
    ctx, prior, _pool = setup({"properties": [prop(key=key, value=SECRET)]})

    def forbidden(_self: Any) -> str:
        raise AssertionError("do not stringify a disk-backed property key/value")

    monkeypatch.setattr(DiskBackedText, "__str__", forbidden)
    result = actions.data_record(ctx, prior)
    (finding,) = result["content_discovery"]["findings"]
    assert finding["value"] == SECRET and finding["object_path"] == "$.rm_configuration.properties[0].value"
    assert plain(finding["locations"][0]["property_key"]) == key


def test_no_completed_content_cancel_propagates_without_probe_or_execute() -> None:
    ctx, prior, pool = setup(apps_status=403)
    ctx.args.probe_submit = True
    cancelled = False
    ctx.cancelled = lambda: cancelled

    def stop() -> None:
        nonlocal cancelled
        cancelled = True

    pool.before_body = stop
    with pytest.raises(NestedSchedulerCancelled):
        stage._data_record(ctx, prior)
    assert all(c["method"] == "GET" for c in pool.calls)
