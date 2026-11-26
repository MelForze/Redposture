"""Private proposed regressions; not executed or installed in tests yet."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.cli_args import parse_args
from redposture_core.clients.http_api import HttpResponse
from redposture_core.data_discovery import render_discovery
from redposture_core.discovery_values import iter_json_chunks
from redposture_core.modules.gitlab import actions, render, stage
from redposture_core.modules.registry import actions as registry_actions
from redposture_core.scheduler import NestedSchedulerCancelled
from redposture_core.stage_runtime import AuditCredentialRun, LineOutputSink, render_record_with_module
from redposture_core.storage_discovery import DiscoveryCollector, discover_gitlab_sources

KEY = "/api/v4/projects/7"
LIST = KEY + "/pipeline_schedules?per_page=100&page=1"
SECRET = "gitlab-schedule-only!42"
REASON = "owned schedule interruption " + "full-cause-" * 20 + "CANCEL-REASON-END"
MISSING = object()


class Streamed:
    def __init__(self, body, *, partial=False):
        self.body = body
        self.partial = partial


def detail(sid=13, *, variables=MISSING, inputs=MISSING):
    value = {
        "id": sid,
        "description": "owned schedule",
        "ref": "refs/heads/main",
        "cron": "0 1 * * *",
        "cron_timezone": "UTC",
        "active": False,
        "owner": {"id": 1, "web_url": "https://outside.invalid/not-a-request"},
    }
    if variables is not MISSING:
        value["variables"] = variables
    if inputs is not MISSING:
        value["inputs"] = inputs
    return value


def routes_for(value):
    return {LIST: [{"id": 13, "active": False}], KEY + "/pipeline_schedules/13": value}


def setup(monkeypatch, routes, *, version="17.7.0", cancel_path=None):
    calls = []
    streamed = {}

    def request(host, port, method, path, timeout, **kwargs):
        assert (host, port, method) == ("qa.invalid", 80, "GET")
        assert kwargs["headers"].get("PRIVATE-TOKEN") == "qa-token"
        calls.append({"method": method, "path": path, "headers": dict(kwargs["headers"])})
        value: Any
        if path == cancel_path:
            raise NestedSchedulerCancelled(REASON)
        if path == "/api/v4/projects/team%2Fapp":
            value = {"id": 7, "path_with_namespace": "team/app", "namespace": {"kind": "user"}}
        elif path in routes:
            value = routes[path]
        elif path.endswith("per_page=100&page=1"):
            value = []
        else:
            raise AssertionError("unexpected route: " + path)
        status = 200
        if isinstance(value, tuple):
            status, value = value
        if isinstance(value, Streamed):
            streamed[path] = value
            return status, b"{}", {"x-redposture-truncated": "true"}, None
        body = value if isinstance(value, bytes) else json.dumps(value).encode()
        return status, body, {}, None

    monkeypatch.setattr(actions, "_http_request", request)

    class Pool:
        def request_stream(self, method, url, *, on_chunk, on_response, **kwargs):
            from urllib.parse import urlsplit

            parsed = urlsplit(url)
            path = parsed.path + ("?" + parsed.query if parsed.query else "")
            assert method == "GET" and parsed.hostname == "qa.invalid" and (parsed.port or 80) == 80
            assert kwargs["headers"].get("PRIVATE-TOKEN") == "qa-token"
            calls.append({"method": method, "path": path, "headers": dict(kwargs["headers"]), "streamed": True})
            wire = streamed[path]
            on_response(200, {})
            for offset in range(0, len(wire.body), 65536):
                on_chunk(wire.body[offset : offset + 65536])
            return HttpResponse(200, b"", {}, error="read timeout" if wire.partial else None, truncated=wire.partial)

        def request(self, *args, **kwargs):
            calls.append({"unexpected_pool_request": str(args[:2])})
            raise AssertionError("later registry/transport work must not run after cancellation")

        def close(self):
            pass

    state = stage.GitLabCombinedState(
        web=actions.GitLabLifecycleState(http=Pool(), scheme="http", host="qa.invalid", port=80),
        registry=registry_actions.RegistryLifecycleState(http=Pool(), scheme="http", host="qa.invalid", port=80),
    )
    args = parse_args(
        [
            "gitlab",
            "-t",
            "http://qa.invalid:80",
            "--project",
            "team/app",
            "--token",
            "qa-token",
            "--discover",
            "--no-color",
        ]
    )
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=80,
        args=args,
        credential=AuditCredentialRun(token="qa-token", source="web_token"),
        lifecycle_state=state.web,
        target=SimpleNamespace(scheme="http", path=""),
        cancelled=lambda: False,
    )
    prior = {
        "host": "qa.invalid",
        "port": 80,
        "is_gitlab": True,
        "status": "valid_credentials",
        "token_valid": True,
        "provided_credentials_ok": True,
        "token_user": {"id": 1, "username": "qa-owned"},
        "project_filters": ["team/app"],
        "token_projects": [],
        "version": version,
        "gitlab_surface": "web",
    }
    return ctx, prior, calls, state


def run(monkeypatch, routes, **kwargs):
    ctx, prior, calls, state = setup(monkeypatch, routes, **kwargs)
    collector = DiscoveryCollector("gitlab", ctx, prior)
    try:
        discover_gitlab_sources(ctx, prior, collector)
        return collector.result(), calls
    finally:
        state.close()


def source(result, kind):
    return next(row for row in result["sources"] if row["id"] == "gitlab." + kind)


def test_schedule_variables_inactive_schedule_selected_project_and_own_place(monkeypatch):
    result, calls = run(
        monkeypatch, routes_for(detail(variables=[{"key": "DB_PASSWORD", "value": SECRET, "variable_type": "env_var"}]))
    )
    assert [row["value"] for row in result["findings"]] == [SECRET]
    finding = result["findings"][0]
    assert "project/team/app/schedule/13/variable/DB_PASSWORD" in finding["object_path"]
    assert finding["locations"][0]["project_id"] == 7
    assert finding["locations"][0]["schedule_id"] == 13
    assert finding["locations"][0]["key"] == "DB_PASSWORD"
    assert source(result, "schedule_variables")["read"] == 1
    assert source(result, "schedule_variables")["complete"] is True
    assert source(result, "schedule_inputs")["requested"] == 0  # known17.7 featureN/A
    assert source(result, "schedule_inputs")["unsupported"] is True
    assert not any(
        "outside.invalid" in row["path"] or "/projects/8/" in row["path"] or "/play" in row["path"] for row in calls
    )
    assert [row["path"] for row in calls].count(KEY + "/pipeline_schedules/13") == 1


def test_visible_empty_variables_and_modern_inputs_are_complete_zero_not_missing(monkeypatch):
    result, _ = run(monkeypatch, routes_for(detail(variables=[], inputs=[])), version="18.1.0")
    assert not result["findings"]
    for name in ["schedule_variables", "schedule_inputs"]:
        row = source(result, name)
        assert row["requested"] == 1 and row["read"] == 0 and row["complete"] is True
        assert row["denied"] == 0


def test_missing_role_filtered_variables_are_unknown_not_denied_or_complete_empty(monkeypatch):
    result, _ = run(monkeypatch, routes_for(detail()), version="17.7.0")
    row = source(result, "schedule_variables")
    assert row["requested"] == 1 and row["read"] == row["denied"] == 0 and row["complete"] is False
    assert result["status"] == "partial" and not result["findings"]


@pytest.mark.parametrize(
    "value", [None, "not-a-list", [{"key": "DB_PASSWORD"}], [{"key": "DB_PASSWORD", "value": None}]]
)
def test_malformed_variables_never_grant_complete_read(monkeypatch, value):
    result, _ = run(monkeypatch, routes_for(detail(variables=value)))
    row = source(result, "schedule_variables")
    assert row["read"] == 0 and row["complete"] is False and row["denied"] == 0
    assert not result["findings"] and result["status"] == "partial"


def test_valid_variable_prefix_survives_later_malformed_entry(monkeypatch):
    result, _ = run(
        monkeypatch, routes_for(detail(variables=[{"key": "DB_PASSWORD", "value": SECRET}, {"key": "BROKEN"}]))
    )
    assert [row["value"] for row in result["findings"]] == [SECRET]
    row = source(result, "schedule_variables")
    assert row["read"] == 1 and row["complete"] is False


def test_returned_optional_inputs_preserve_string_array_and_neutral_scalar_types(monkeypatch):
    result, _ = run(
        monkeypatch,
        routes_for(
            detail(
                variables=[],
                inputs=[
                    {"name": "password", "value": SECRET},
                    {"name": "fragments", "value": ["password=gitlab-array-input!73"]},
                    {"name": "enabled", "value": False},
                    {"name": "count", "value": 0},
                ],
            )
        ),
        version="18.1.0",
    )
    assert {row["value"] for row in result["findings"]} == {SECRET, "gitlab-array-input!73"}
    assert source(result, "schedule_inputs")["read"] == 4 and source(result, "schedule_inputs")["complete"] is True


@pytest.mark.parametrize("version", ["17.11.0", "18.0.0", "unknown"])
def test_absent_inputs_with_unknown_feature_or_role_visibility_do_not_become_empty(monkeypatch, version):
    result, _ = run(monkeypatch, routes_for(detail(variables=[])), version=version)
    row = source(result, "schedule_inputs")
    assert row["requested"] == row["read"] == row["denied"] == 0
    assert row["complete"] is row["unsupported"] is False
    assert any("inputs" in reason and "applicability" in reason for reason in result["partial_reasons"])


@pytest.mark.parametrize("endpoint", [LIST, KEY + "/pipeline_schedules/13"])
@pytest.mark.parametrize("status", [401, 403, 404, 429, 500])
def test_http_failures_never_scan_secret_shaped_error_body(monkeypatch, endpoint, status):
    routes = routes_for(detail(variables=[{"key": "password", "value": SECRET}]))
    routes[endpoint] = (status, {"id": 13, "variables": [{"key": "password", "value": SECRET}]})
    result, _ = run(monkeypatch, routes)
    assert not result["findings"]
    row = source(result, "schedule_catalog" if endpoint == LIST else "schedule_definitions")
    assert row["read"] == 0 and row["complete"] is False and row["denied"] == int(status in {401, 403})


def test_catalog_pagination_deduplicates_schedule_ids_without_widening_projects(monkeypatch):
    routes = {LIST: [{"id": 13}] * 100, KEY + "/pipeline_schedules?per_page=100&page=2": [{"id": 14}]}
    routes[KEY + "/pipeline_schedules/13"] = detail(13, variables=[{"key": "password", "value": SECRET}])
    routes[KEY + "/pipeline_schedules/14"] = detail(14, variables=[])
    result, calls = run(monkeypatch, routes)
    assert source(result, "schedule_catalog")["read"] == 2 and source(result, "schedule_catalog")["complete"] is True
    assert sum(row["path"] == KEY + "/pipeline_schedules/13" for row in calls) == 1
    assert sum(row["path"] == KEY + "/pipeline_schedules/14" for row in calls) == 1
    assert [row["value"] for row in result["findings"]] == [SECRET]


@pytest.mark.parametrize("value", [detail(99, variables=[{"key": "password", "value": SECRET}]), {"id": True}, {}])
def test_detail_identity_mismatch_never_scans_foreign_value(monkeypatch, value):
    result, _ = run(monkeypatch, routes_for(value))
    assert not result["findings"]
    assert source(result, "schedule_definitions")["read"] == 0
    assert source(result, "schedule_definitions")["complete"] is False


@pytest.mark.parametrize("origin", ["wiki", "schedule"])
@pytest.mark.parametrize("output_format", ["txt", "json"])
def test_configured_data_hook_saved_output_keeps_completed_source_after_cancel_and_skips_registry(
    monkeypatch, tmp_path, origin, output_format
):
    routes: dict[str, Any]
    if origin == "wiki":
        routes = {
            KEY + "/wikis?with_content=1&per_page=100&page=1": [
                {"slug": "first", "content": 'password="' + SECRET + '"'},
                {"slug": "later"},
            ]
        }
        cancel_path = KEY + "/wikis/later"
    else:
        routes = {
            LIST: [{"id": 13}, {"id": 14}],
            KEY + "/pipeline_schedules/13": detail(variables=[{"key": "password", "value": SECRET}]),
        }
        cancel_path = KEY + "/pipeline_schedules/14"
    ctx, prior, calls, state = setup(monkeypatch, routes, cancel_path=cancel_path)
    ctx.lifecycle_state = state
    prior["gitlab_surface"] = "web_and_registry"
    prior["container_registry"] = {"host": "qa.invalid", "port": 80, "is_registry": True, "status": "open_no_auth"}
    spec = stage.build_gitlab_spec(ctx.args)
    assert spec.data is not None
    saved = tmp_path / ("saved." + output_format)
    sink = LineOutputSink(str(saved), lambda _line: None)
    try:
        output = spec.data(ctx, AuditRecord.from_mapping(prior, module="gitlab"))
        public = output.to_dict()
        assert public["token_valid"] is public["provided_credentials_ok"] is True
        assert public["cancelled"] is True and public["content_discovery"]["status"] == "partial"
        assert [row["value"] for row in public["content_discovery"]["findings"]] == [SECRET]
        assert "CANCEL-REASON-END" in public["error"]
        if output_format == "json":
            sink.emit_json_chunks(iter_json_chunks(public))
        else:
            sink.emit_many(render_record_with_module(render, output, "txt", debug=True))
            sink.emit_many(render_discovery("gitlab", public))
    finally:
        sink.close()
        state.close()
    raw = saved.read_text()
    assert SECRET in raw and "\x1b" not in raw and "object at" not in raw
    assert calls[-1]["path"] == cancel_path
    assert not any("unexpected_pool_request" in row or row.get("path", "").startswith("/v2") for row in calls)


def test_visible_empty_schedule_catalog_does_not_invent_detail_or_field_reads(monkeypatch):
    result, calls = run(monkeypatch, {LIST: []})
    row = source(result, "schedule_catalog")
    assert row["requested"] == 1 and row["read"] == 0 and row["complete"] is True
    assert source(result, "schedule_definitions")["requested"] == 0
    assert source(result, "schedule_variables")["requested"] == 0
    assert not any(row["path"].startswith(KEY + "/pipeline_schedules/") for row in calls)


def test_masked_variable_attribute_does_not_discard_actual_returned_plaintext(monkeypatch):
    result, _ = run(monkeypatch, routes_for(detail(variables=[{"key": "password", "value": SECRET, "masked": True}])))
    assert [row["value"] for row in result["findings"]] == [SECRET]
    assert source(result, "schedule_variables")["complete"] is True


def test_early_data_cancellation_with_no_completed_source_propagates_without_synthetic_saved_report(
    monkeypatch, tmp_path
):
    ctx, prior, calls, state = setup(monkeypatch, {})
    ctx.lifecycle_state = state
    ctx.cancelled = lambda: True
    spec = stage.build_gitlab_spec(ctx.args)
    assert spec.data is not None
    saved = tmp_path / "early.json"
    sink = LineOutputSink(str(saved), lambda _line: None)
    sink.prepare()
    try:
        with pytest.raises(NestedSchedulerCancelled):
            spec.data(ctx, AuditRecord.from_mapping(prior, module="gitlab"))
    finally:
        sink.close()
        state.close()
    assert calls == [] and saved.read_text() == ""


@pytest.mark.parametrize("partial", [False, True])
def test_actual_streamed_detail_keeps_closed_values_without_completing_partial_document(monkeypatch, partial):
    value = detail(
        variables=[{"key": "password", "value": SECRET}], inputs=[{"name": "password", "value": "gitlab-input-only!73"}]
    )
    raw = json.dumps(value).encode()
    if partial:
        raw = raw[:-1] + b',"later":"unterminated'
    routes = routes_for(Streamed(raw, partial=partial))
    result, calls = run(monkeypatch, routes, version="18.1.0")
    assert {row["value"] for row in result["findings"]} == {SECRET, "gitlab-input-only!73"}
    for kind in ["schedule_definitions", "schedule_variables", "schedule_inputs"]:
        row = source(result, kind)
        assert row["complete"] is (not partial)
        assert row["read"] == (0 if partial and kind == "schedule_definitions" else 1)
    assert sum(row["path"] == KEY + "/pipeline_schedules/13" for row in calls) == 2  # existing bounded fallback


def test_incomplete_input_candidate_is_not_repaired_into_a_secret(monkeypatch):
    value = detail(variables=[{"key": "password", "value": SECRET}])
    raw = json.dumps(value).encode()[:-1] + b',"inputs":[{"name":"password","value":"NEVER-CLOSED-INPUT'
    result, _ = run(monkeypatch, routes_for(Streamed(raw, partial=True)), version="18.1.0")
    assert [row["value"] for row in result["findings"]] == [SECRET]
    assert source(result, "schedule_variables")["read"] == 1
    assert source(result, "schedule_variables")["complete"] is False
    assert source(result, "schedule_inputs")["read"] == 0
    assert source(result, "schedule_inputs")["complete"] is False


def test_actually_returned_inputs_override_earlier_old_version_absence_without_sticky_unsupported(monkeypatch):
    routes = {
        LIST: [{"id": 13}, {"id": 14}],
        KEY + "/pipeline_schedules/13": detail(13, variables=[]),
        KEY + "/pipeline_schedules/14": detail(14, variables=[], inputs=[]),
    }
    result, _ = run(monkeypatch, routes, version="17.7.0")
    row = source(result, "schedule_inputs")
    assert row["requested"] == 2 and row["read"] == 0
    assert row["unsupported"] is False and row["complete"] is False
    assert result["status"] == "partial"


@pytest.mark.parametrize(
    "version",
    ["9" * 5000 + ".7.0", "17." + "9" * 5000 + ".0", "not-a-version", "17x7"],
    ids=["oversized_major", "oversized_minor", "non_version", "invalid_separator"],
)
def test_malformed_or_oversized_version_is_unknown_without_aborting_report(monkeypatch, version):
    result, _ = run(monkeypatch, routes_for(detail(variables=[])), version=version)
    row = source(result, "schedule_inputs")
    assert row["unsupported"] is False and row["complete"] is False
    assert any("applicability_unknown" in reason for reason in result["partial_reasons"])
    assert source(result, "schedule_variables")["complete"] is True


def test_actual_returned_inputs_survive_oversized_version_metadata(monkeypatch):
    result, _ = run(
        monkeypatch,
        routes_for(detail(variables=[], inputs=[{"name": "password", "value": SECRET}])),
        version="9" * 5000 + ".7.0",
    )
    assert [row["value"] for row in result["findings"]] == [SECRET]
    assert source(result, "schedule_inputs")["read"] == 1
    assert source(result, "schedule_inputs")["complete"] is True
    assert source(result, "schedule_inputs")["unsupported"] is False
