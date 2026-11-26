"""Closed-row publication, selected transport and cancellation ownership."""

from __future__ import annotations

import contextlib
import gzip
import io
import json
from urllib.parse import urlsplit

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.clients.http_api import HttpResponse
from redposture_core.data_discovery import render_discovery
from redposture_core.discovery_values import iter_json_chunks
from redposture_core.modules.harbor.discover_transport import _RowDocument
from redposture_core.modules.registry import actions, stage
from redposture_core.scheduler import NestedSchedulerCancelled
from redposture_core.stage_runtime import LineOutputSink, render_record_with_module
from redposture_core.storage_discovery import DiscoveryCollector, discover_registry_sources
from tests.test_harbor_integration_config import CAT, HEADER, policy, setup, src


def test_row_document_closed_rows_are_once_after_base_put_and_end_and_not_replayed():
    seen = []
    doc = _RowDocument(deadline=float("inf"), on_row=lambda row: seen.append(dict(row)))
    try:
        doc.feed(b'[{"id":11},')
        assert seen == [{"id": 11}]
        doc.feed(b'{"id":12,"name":"still-open')
        assert seen == [{"id": 11}]
        assert len(doc.completed_array()) == 1
        assert len(doc.completed_array()) == 1
        assert seen == [{"id": 11}]
    finally:
        doc.close()
    assert seen == [{"id": 11}]


def test_normal_finish_and_partial_observation_never_replay_closed_row_callbacks():
    seen = []
    doc = _RowDocument(deadline=float("inf"), on_row=lambda row: seen.append(row["id"]))
    try:
        doc.feed(b'[{"id":11},{"id":12}]')
        assert seen == [11, 12]
        assert len(doc.finish()) == 2
        assert len(doc.partial_value(completed_arrays_only=True)) == 2
        assert len(doc.completed_array()) == 2
        assert seen == [11, 12]
    finally:
        doc.close()


@pytest.mark.parametrize("wire", [b"[1]", b'["password=must-not-be-a-policy"]', b'[[{"id":11}]]', b"[true]", b"[null]"])
def test_non_object_root_items_are_not_published_as_policy_models(wire):
    seen = []
    doc = _RowDocument(deadline=float("inf"), on_row=seen.append)
    try:
        doc.feed(wire)
        doc.finish()
        assert seen == [] and doc.invalid_root_rows == 1
    finally:
        doc.close()


def install(monkeypatch, wire, *, encoding="", after_first=None, response_error=None, status=200, chunks=None):
    ctx, prior, calls = setup(monkeypatch, {CAT: []})
    state = ctx.lifecycle_state
    delegate = state.http
    observations = {"feeds": 0, "kwargs": []}

    class Pool:
        def request_stream(self, method, url, *, on_response, on_chunk, **kwargs):
            parsed = urlsplit(url)
            path = parsed.path + ("?" + parsed.query if parsed.query else "")
            if path != CAT:
                return delegate.request_stream(method, url, on_response=on_response, on_chunk=on_chunk, **kwargs)
            calls.append(
                {"method": method, "path": path, "headers": dict(kwargs["headers"]), "streamed": True, "url": url}
            )
            observations["kwargs"].append(kwargs)
            assert method == "GET" and parsed.hostname == "qa.invalid" and parsed.port == 80
            assert (
                kwargs["headers"]["Authorization"] == actions._auth_headers("qa-user", "qa-pass", None)["Authorization"]
            )
            on_response(
                status, {"Content-Type": "application/json", **({"Content-Encoding": encoding} if encoding else {})}
            )
            try:
                for i, part in enumerate(chunks if chunks is not None else [wire]):
                    on_chunk(part)
                    observations["feeds"] += 1
                    if i == 0 and after_first is not None:
                        after_first(ctx, state)
            except Exception as exc:
                # Actual HttpSessionPool also normalizes callback exceptions;
                # the owning reader must retain cancellation identity separately.
                return HttpResponse(status, b"", {}, error="normalized " + type(exc).__name__, truncated=True)
            return HttpResponse(status, b"", {}, error=response_error, truncated=bool(response_error))

        def close(self):
            delegate.close()

    state.http = Pool()
    return ctx, prior, calls, observations


@pytest.mark.parametrize("fault", ["none", "json", "utf8", "gzip", "gzip_eof", "gzip_crc"])
def test_actual_reader_closed_policy_survives_codec_tail_faults_after_document_close(monkeypatch, fault):
    plain = json.dumps([policy()]).encode()
    encoding = ""
    if fault == "json":
        wire = plain[:-1] + b',{"id":12,"name":"unfinished'
    elif fault == "utf8":
        wire = plain[:-1] + b',{"id":12,"name":"broken\xff'
    elif fault.startswith("gzip"):
        wire = gzip.compress(plain)
        encoding = "gzip"
        if fault == "gzip_eof":
            wire = wire[:-5]
        elif fault == "gzip_crc":
            wire = wire[:-8] + bytes([wire[-8] ^ 1]) + wire[-7:]
    else:
        wire = plain
    ctx, prior, calls, obs = install(monkeypatch, wire, encoding=encoding)
    c = DiscoveryCollector("harbor", ctx, prior)
    try:
        discover_registry_sources(ctx, prior, c, "harbor")
        result = c.result()
        assert [f["value"] for f in result["findings"]] == [HEADER]
        assert src(result, "webhook_policies")["read"] == 1
        assert src(result, "webhook_policies")["complete"] is (fault in {"none", "gzip"})
        assert len([r for r in calls if r["path"] == CAT]) == 1
        assert obs["kwargs"][0]["follow_redirects_enabled"] is False
        assert obs["kwargs"][0]["allow_cross_origin_redirects"] is False
        assert obs["kwargs"][0]["preserve_authorization_on_cross_origin"] is False
        # materialize output only after read_configuration's document finally closed
        saved = "".join(iter_json_chunks(result))
        assert HEADER in saved and "\x1b" not in saved
    finally:
        ctx.lifecycle_state.close()


@pytest.mark.parametrize(
    "wire",
    [
        b'[{"id":11,"project_id":7,"targets":[{"auth_header":"NEVER-CLOSED',
        b'[{"id":11,"project_id":7,"targets":[{"auth_header":"broken\xff',
    ],
)
def test_incomplete_first_policy_never_publishes_a_candidate(monkeypatch, wire):
    ctx, prior, _, _ = install(monkeypatch, wire)
    c = DiscoveryCollector("harbor", ctx, prior)
    try:
        discover_registry_sources(ctx, prior, c, "harbor")
        result = c.result()
        assert not result["findings"] and src(result, "webhook_policies")["read"] == 0
        assert src(result, "webhook_policies")["complete"] is False
    finally:
        ctx.lifecycle_state.close()


@pytest.mark.parametrize("fmt", ["json", "txt"])
def test_real_collector_callback_cancel_keeps_earlier_owned_content_in_public_saved_output(monkeypatch, tmp_path, fmt):
    first = b"[" + json.dumps(policy()).encode()

    def cancel(ctx, _state):
        ctx.cancelled = lambda: True

    ctx, prior, calls, obs = install(monkeypatch, b"", chunks=[first, b',{"id":12}'], after_first=cancel)
    monkeypatch.setattr(actions, "collect_registry_data", lambda _ctx, _record, _options: dict(prior))
    spec = stage.build_registry_spec(ctx.args, product="harbor")
    assert spec.data is not None
    try:
        record = spec.data(ctx, AuditRecord.from_mapping(prior, module="harbor"))
        data = record.to_dict()
        assert data["cancelled"] is True and data["error"] == "discovery cancelled"
        assert data["provided_credentials_ok"] is True
        assert data["content_discovery"]["status"] == "partial"
        assert [f["value"] for f in data["content_discovery"]["findings"]] == [HEADER]
        assert src(data["content_discovery"], "webhook_policies")["read"] == 1
        assert obs["feeds"] == 1 and calls[-1]["path"] == CAT
        assert not any("/v2/" in r["path"] for r in calls)
        path = tmp_path / ("saved." + fmt)
        sink = LineOutputSink(str(path), lambda _line: None)
        sink.prepare()
        try:
            if fmt == "json":
                with contextlib.redirect_stdout(io.StringIO()):
                    sink.emit_json_chunks(iter_json_chunks(data))
            else:
                sink.emit_many(render_record_with_module(spec.render_module, record, "txt", debug=True))
                sink.emit_many(render_discovery("harbor", data))
        finally:
            sink.close()
        assert HEADER in path.read_text() and "\x1b" not in path.read_text()
    finally:
        ctx.lifecycle_state.close()


@pytest.mark.parametrize("prefix", [b"[", b'[{"id":11,"project_id":7,"name":"only-catalog"}'])
def test_early_or_catalog_only_cancel_still_raises_without_synthetic_data(monkeypatch, prefix):
    def cancel(ctx, _state):
        ctx.cancelled = lambda: True

    ctx, prior, calls, obs = install(monkeypatch, b"", chunks=[prefix, b",{}"], after_first=cancel)
    monkeypatch.setattr(actions, "collect_registry_data", lambda _ctx, _record, _options: dict(prior))
    spec = stage.build_registry_spec(ctx.args, product="harbor")
    assert spec.data is not None
    try:
        with pytest.raises(NestedSchedulerCancelled, match="discovery cancelled"):
            spec.data(ctx, AuditRecord.from_mapping(prior, module="harbor"))
        assert obs["feeds"] == 1 and calls[-1]["path"] == CAT
        assert not any("/v2/" in r["path"] for r in calls)
    finally:
        ctx.lifecycle_state.close()


def test_closed_lifecycle_after_committed_row_stops_later_body_and_all_oci_calls(monkeypatch):
    def close(_ctx, state):
        state.closed = True

    ctx, prior, calls, obs = install(
        monkeypatch, b"", chunks=[b"[" + json.dumps(policy()).encode(), b",{}]"], after_first=close
    )
    c = DiscoveryCollector("harbor", ctx, prior)
    try:
        discover_registry_sources(ctx, prior, c, "harbor")
        result = c.result()
        assert [f["value"] for f in result["findings"]] == [HEADER]
        assert src(result, "webhook_policies")["read"] == 1 and not src(result, "webhook_policies")["complete"]
        assert obs["feeds"] == 1 and calls[-1]["path"] == CAT
        assert not any("/v2/" in r["path"] for r in calls)
    finally:
        ctx.lifecycle_state.close()


@pytest.mark.parametrize("origin", ["unresolved", "closed", "missing_pool"])
def test_new_routes_do_not_guess_or_fallback_without_confirmed_owned_origin(monkeypatch, origin):
    ctx, prior, calls = setup(monkeypatch, {CAT: [policy()]})
    if origin == "unresolved":
        ctx.lifecycle_state.origin_resolved = False
    elif origin == "closed":
        ctx.lifecycle_state.closed = True
    else:
        ctx.lifecycle_state.http = None
    c = DiscoveryCollector("harbor", ctx, prior)
    try:
        discover_registry_sources(ctx, prior, c, "harbor")
        result = c.result()
        assert not result["findings"]
        assert not any(
            r["path"].startswith("/api/v2.0/projects/qa") and "/repositories" not in r["path"] for r in calls
        )
        assert src(result, "webhook_policies")["read"] == 0
    finally:
        ctx.lifecycle_state.close()


@pytest.mark.parametrize("enabled", [None, "False", 1, "MISSING"])
def test_malformed_enabled_does_not_make_a_complete_policy_model_but_keeps_closed_value(monkeypatch, enabled):
    from tests.test_harbor_integration_config import run

    value = policy(enabled=enabled)
    if enabled == "MISSING":
        value.pop("enabled")
    result, _, prior = run(monkeypatch, {CAT: [value]})
    assert [f["value"] for f in result["findings"]] == [HEADER]
    row = src(result, "webhook_policies")
    assert row["read"] == 0 and row["complete"] is False and row["denied"] == 0
    assert result["status"] == "partial" and prior["provided_credentials_ok"] is True


@pytest.mark.parametrize("enabled", [False, True])
def test_exact_boolean_enabled_models_remain_readable_without_active_execution(monkeypatch, enabled):
    from tests.test_harbor_integration_config import run

    result, calls, _ = run(monkeypatch, {CAT: [policy(enabled=enabled)]})
    assert [f["value"] for f in result["findings"]] == [HEADER]
    assert src(result, "webhook_policies")["read"] == 1
    assert src(result, "webhook_policies")["complete"] is True
    assert not any("/executions" in row["path"] or "/test" in row["path"] or "/ping" in row["path"] for row in calls)


@pytest.mark.parametrize("value", [1, "password=not-a-policy!42", [policy()], None])
def test_actual_public_catalog_excludes_nonobject_items_from_read_and_findings(monkeypatch, value):
    ctx, prior, _, _ = install(monkeypatch, json.dumps([value]).encode())
    c = DiscoveryCollector("harbor", ctx, prior)
    try:
        discover_registry_sources(ctx, prior, c, "harbor")
        result = c.result()
        assert not result["findings"]
        assert src(result, "webhook_catalog")["read"] == 0
        assert src(result, "webhook_catalog")["complete"] is False
        assert src(result, "webhook_policies")["read"] == 0
    finally:
        ctx.lifecycle_state.close()


def test_real_collector_deadline_after_first_row_preserves_it_without_later_api(monkeypatch):
    import time

    def expire(_ctx, _state):
        c.deadline = time.monotonic() - 1

    ctx, prior, calls, obs = install(
        monkeypatch, b"", chunks=[b"[" + json.dumps(policy()).encode(), b",{}]"], after_first=expire
    )
    c = DiscoveryCollector("harbor", ctx, prior)
    try:
        discover_registry_sources(ctx, prior, c, "harbor")
        result = c.result()
        assert [f["value"] for f in result["findings"]] == [HEADER]
        assert src(result, "webhook_policies")["read"] == 1
        assert src(result, "webhook_policies")["complete"] is False
        assert obs["feeds"] == 1 and calls[-1]["path"] == CAT
        assert not any("/v2/" in row["path"] for row in calls)
        assert any("discover_time" in reason for reason in result["partial_reasons"])
    finally:
        ctx.lifecycle_state.close()


def test_unsupported_content_encoding_does_not_turn_bytes_into_configuration(monkeypatch):
    ctx, prior, _, _ = install(monkeypatch, json.dumps([policy()]).encode(), encoding="deflate")
    c = DiscoveryCollector("harbor", ctx, prior)
    try:
        discover_registry_sources(ctx, prior, c, "harbor")
        result = c.result()
        assert not result["findings"]
        row = src(result, "webhook_catalog")
        assert row["read"] == row["denied"] == 0 and row["complete"] is False
    finally:
        ctx.lifecycle_state.close()


def test_non_harbor_nested_cancel_rethrows_the_same_exception_even_with_completed_finding(monkeypatch):
    from redposture_core.cli_args import parse_args

    ctx, prior, _ = setup(monkeypatch, {CAT: []})
    ctx.args = parse_args(["nexus", "-t", "http://qa.invalid:80", "--discover", "--no-color"])
    prior = {**prior, "is_nexus": True}
    sentinel = NestedSchedulerCancelled("same-exception-full-reason!42")

    def interrupted(_ctx, _record, collector, product):
        assert product == "nexus"
        collector.add("completed", {"password": "owned-before-cancel!42"})
        assert collector.result()["findings"]
        raise sentinel

    monkeypatch.setattr(actions, "collect_registry_data", lambda _ctx, _record, _options: dict(prior))
    monkeypatch.setattr(stage, "discover_registry_sources", interrupted)
    spec = stage.build_registry_spec(ctx.args, product="nexus")
    assert spec.data is not None
    try:
        with pytest.raises(NestedSchedulerCancelled) as caught:
            spec.data(ctx, AuditRecord.from_mapping(prior, module="nexus"))
        assert caught.value is sentinel
    finally:
        ctx.lifecycle_state.close()


@pytest.mark.parametrize("field", ["url", "description"])
def test_large_remote_registry_string_concepts_keep_complete_owned_value_and_place(monkeypatch, field):
    import hashlib

    from redposture_core.discovery_values import DiskBackedText
    from tests.test_harbor_integration_config import run

    carrier = "https://qa:owned-uri-pass%4073@remote.invalid/" + "long-owned-path-" * 6000
    remote = "/api/v2.0/registries?page_size=100&page=1"
    value = {
        "id": 41,
        "name": "owned-mirror",
        "type": "harbor",
        "url": "https://remote.invalid",
        "description": "owned",
    }
    value[field] = carrier
    result, calls, _ = run(monkeypatch, {CAT: [], remote: [value]}, image="")
    row = src(result, "remote_registry_config")
    assert row["read"] == 1 and row["complete"] is True and row["denied"] == 0
    expected = hashlib.sha256(carrier.encode()).hexdigest()
    matched = [
        f for f in result["findings"] if isinstance(f["value"], DiskBackedText) and f["value"].digest == expected
    ]
    assert len(matched) == 1
    assert matched[0]["object_path"] == "$.harbor/remote_registry/41." + field
    assert matched[0]["locations"][0]["registry_id"] == 41
    assert not any("remote.invalid" in c["path"] or "/registries/41" in c["path"] for c in calls)


@pytest.mark.parametrize("surface", ["webhook", "remote_registry"])
def test_neutral_description_retains_the_same_low_confidence_candidate_as_common_scanner(monkeypatch, surface):
    from tests.test_harbor_integration_config import run

    token = "d8Aa1Qk7Vn2Yx9Pm4Rj6Cs0Tf5Hu3Le8"
    ctx, prior, _ = setup(monkeypatch, {CAT: []})
    common = DiscoveryCollector("harbor", ctx, prior)
    common.add("reference.description", token, field_name="description")
    reference = [f for f in common.result()["findings"] if f["value"] == token]
    assert len(reference) == 1 and reference[0]["confidence"] == "low"
    if surface == "webhook":
        result, _, _ = run(monkeypatch, {CAT: [policy(description=token)]})
        expected_place = "$.harbor/project/qa/webhook/11.description"
    else:
        remote = "/api/v2.0/registries?page_size=100&page=1"
        value = {"id": 41, "name": "owned", "type": "harbor", "url": "https://remote.invalid", "description": token}
        result, _, _ = run(monkeypatch, {CAT: [], remote: [value]}, image="")
        expected_place = "$.harbor/remote_registry/41.description"
    actual = [f for f in result["findings"] if f["value"] == token]
    assert len(actual) == 1 and actual[0]["confidence"] == reference[0]["confidence"]
    assert actual[0]["type"] == reference[0]["type"] and actual[0]["object_path"] == expected_place


def test_actual_basic_username_keeps_entropy_exclusion_without_suppressing_other_metadata(monkeypatch):
    from tests.test_harbor_integration_config import run

    username = "d8Aa1Qk7Vn2Yx9Pm4Rj6Cs0Tf5Hu3Le8"
    remote = "/api/v2.0/registries?page_size=100&page=1"
    value = {
        "id": 41,
        "name": "owned",
        "type": "harbor",
        "url": "https://remote.invalid",
        "description": "ordinary text",
        "credential": {"type": "basic", "access_key": username, "access_secret": "*****"},
    }
    result, _, _ = run(monkeypatch, {CAT: [], remote: [value]}, image="")
    assert not any(f["value"] in {username, "*****"} for f in result["findings"])
    assert src(result, "remote_registry_config")["read"] == 1
    assert src(result, "remote_registry_config")["complete"] is True
