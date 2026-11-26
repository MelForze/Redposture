"""Config entry reads must remain inside the selected Consul actor and scope."""

from __future__ import annotations

import json
import time
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.clients.http_api import HttpResponse
from redposture_core.data_discovery import render_discovery
from redposture_core.discovery_values import iter_json_chunks
from redposture_core.modules.consul import actions, execution, stage
from redposture_core.modules.consul import discover as config_discover
from redposture_core.scheduler import NestedSchedulerCancelled


def _run(
    monkeypatch,
    *,
    row=None,
    status=200,
    headers=None,
    key=None,
    error=None,
    discover=True,
    tail=None,
    duplicate=False,
    token="selected-token",
    username=None,
    password=None,
    expire=False,
    cancel=False,
    error_body=None,
    selector=None,
    target_kind="proxy-defaults",
):
    calls = []

    class Pool:
        def request_stream(self, method, url, *, on_response, on_chunk, **kwargs):
            assert method == "GET"
            selected = actions._consul_headers(token, username, password)
            assert {k: v for k, v in kwargs["headers"].items() if k in {"X-Consul-Token", "Authorization"}} == selected
            assert not kwargs["allow_cross_origin_redirects"]
            assert not kwargs["preserve_authorization_on_cross_origin"]
            assert kwargs["chunk_size"] == 65536 and kwargs["timeout"] > 0
            path = urlsplit(url).path
            if path in {"/mount/v1/agent/services", "/mount/v1/agent/checks"}:
                # Independently typed replies for the new local-agent sources;
                # the existing config-only trace and assertions stay intact.
                on_response(200, {"Content-Type": "application/json"})
                on_chunk(b"{}")
                return HttpResponse(200, b"", {"Content-Type": "application/json"})
            assert path.startswith("/mount/v1/config/")
            kind = path.rsplit("/", 1)[-1]
            calls.append(kind)
            body = [row] if row is not None and kind == target_kind else []
            if duplicate:
                body *= 2
            code = status if kind == target_kind else 200
            response_headers = {"Content-Type": "application/json", **(headers or {})}
            on_response(code, response_headers)
            wire = json.dumps(body, ensure_ascii=False).encode()
            if error_body is not None and kind == target_kind:
                wire = error_body
            if tail is not None and kind == target_kind:
                wire = wire[:-1] + tail
            for offset in range(0, len(wire), 7):
                on_chunk(wire[offset : offset + 7])
            return HttpResponse(code, b"", response_headers, error=error if kind == target_kind else None)

    state = actions.ConsulLifecycleState(scheme="http", host="qa", port=8500, base_path="/mount", http=Pool())
    state.auth_headers = {"X-Consul-Token": "stale-last-attempt", "Authorization": "Basic stale"}
    ctx = SimpleNamespace(
        host="qa",
        port=8500,
        lifecycle_state=state,
        args=SimpleNamespace(discover=discover, discover_time=30, kv_key=key),
        credential=SimpleNamespace(token=token, username=username, password=password),
        cancelled=lambda: cancel,
    )
    prior = {
        "host": "qa",
        "port": 8500,
        "is_consul": True,
        "status": "valid_credentials",
        "provided_credentials_ok": True,
    }

    def legacy(call_ctx, _options, *, run_deep_checks):
        assert call_ctx is ctx and run_deep_checks
        if discover:
            assert state.discovery_collector is not None
            with state.discovery_collector.source_attempt("consul.kv_values") as evidence:
                evidence.accept(0)
            if expire:
                state.discovery_collector.deadline = time.monotonic() - 1
        return dict(prior)

    monkeypatch.setattr(actions, "_consul_lifecycle_call", legacy)
    options = {"dump_requested": True, "kv_key": key}
    if selector:
        options[selector] = "selected-object"
    result = actions.collect_consul_data(ctx, prior, options)
    return result, calls


def _config(**change):
    return {"Kind": "proxy-defaults", "Name": "global", "Config": {"password": "qa-consul-config-secret!53"}, **change}


def test_config_entries_are_scanned_with_own_token_and_mount_prefix(monkeypatch):
    result, calls = _run(monkeypatch, row=_config())
    report = result["content_discovery"]
    assert [f["value"] for f in report["findings"]] == ["qa-consul-config-secret!53"]
    assert "proxy-defaults" in str(report["findings"][0]["object_path"])
    assert "global" in str(report["findings"][0]["object_path"])
    assert result["provided_credentials_ok"] is True
    assert report["status"] == "complete"
    assert len(calls) == len(set(calls)) and "proxy-defaults" in calls
    rows = {r["id"]: r for r in report["sources"]}
    assert rows["consul.config_entries.proxy-defaults"]["read"] == 1
    assert rows["consul.config_entries.proxy-defaults"]["complete"]


def test_empty_config_lists_do_not_invent_individual_object_reads(monkeypatch):
    result, calls = _run(monkeypatch)
    assert calls
    report = result["content_discovery"]
    assert report["status"] == "complete" and not report["findings"]
    row = next(r for r in report["sources"] if r["id"] == "consul.config_entries.proxy-defaults")
    assert row["requested"] == 1 and row["read"] == 0 and row["complete"]


@pytest.mark.parametrize("status", [401, 403, 404, 429, 503])
def test_unreadable_config_family_is_not_complete_or_an_auth_verdict(monkeypatch, status):
    result, calls = _run(monkeypatch, row=_config(), status=status)
    report = result["content_discovery"]
    assert "proxy-defaults" in calls
    assert report["status"] != "complete" and not report["findings"]
    row = next(r for r in report["sources"] if r["id"] == "consul.config_entries.proxy-defaults")
    assert row["read"] == 0 and not row["complete"]
    assert row["denied"] == int(status in {401, 403})
    assert result["provided_credentials_ok"] is True


@pytest.mark.parametrize("row", [_config(Kind="service-defaults"), _config(Name=""), _config(Name=[]), "invalid-row"])
def test_invalid_config_identity_does_not_publish_its_content(monkeypatch, row):
    result, _ = _run(monkeypatch, row=row)
    report = result["content_discovery"]
    assert report["status"] != "complete" and not report["findings"]


def test_acl_filtered_catalogue_keeps_readable_rows_but_is_partial(monkeypatch):
    result, _ = _run(monkeypatch, row=_config(), headers={"X-Consul-Results-Filtered-By-ACLs": "true"})
    report = result["content_discovery"]
    assert [f["value"] for f in report["findings"]] == ["qa-consul-config-secret!53"]
    assert report["status"] == "partial"


def test_explicit_kv_key_does_not_expand_to_global_config_entries(monkeypatch):
    result, calls = _run(monkeypatch, row=_config(), key="selected/key")
    assert not calls and result["content_discovery"]["status"] == "complete"
    rows = [r for r in result["content_discovery"]["sources"] if r["id"].startswith("consul.config_entries.")]
    assert rows and all(r["requested"] == r["read"] == 0 for r in rows)


def test_ordinary_dump_does_not_start_configuration_discovery(monkeypatch):
    result, calls = _run(monkeypatch, row=_config(), discover=False)
    assert not calls and "content_discovery" not in result


@pytest.mark.parametrize(
    "error,tail", [("connection reset", None), (None, b', {"Kind":'), (None, b', {"partial":"bad\xff')]
)
def test_failed_tail_keeps_completed_config_objects(monkeypatch, error, tail):
    result, _ = _run(monkeypatch, row=_config(), error=error, tail=tail)
    report = result["content_discovery"]
    assert [f["value"] for f in report["findings"]] == ["qa-consul-config-secret!53"]
    assert report["status"] == "partial"
    row = next(r for r in report["sources"] if r["id"] == "consul.config_entries.proxy-defaults")
    assert row["read"] == 1 and not row["complete"]


def test_duplicate_config_rows_do_not_duplicate_findings_or_requests(monkeypatch):
    result, calls = _run(monkeypatch, row=_config(), duplicate=True)
    report = result["content_discovery"]
    assert report["status"] == "complete"
    assert [f["value"] for f in report["findings"]] == ["qa-consul-config-secret!53"]
    assert calls.count("proxy-defaults") == 1


@pytest.mark.parametrize(
    "token,username,password", [(None, None, None), (None, "proxy-user", "own-pass"), ("own-token", None, None)]
)
def test_config_request_does_not_borrow_last_candidate_headers(monkeypatch, token, username, password):
    result, calls = _run(monkeypatch, row=_config(), token=token, username=username, password=password)
    assert calls == list(config_discover.CONFIG_KINDS)
    assert result["content_discovery"]["status"] == "complete"
    assert [f["value"] for f in result["content_discovery"]["findings"]] == ["qa-consul-config-secret!53"]


def test_expired_shared_deadline_does_not_start_config_requests(monkeypatch):
    result, calls = _run(monkeypatch, row=_config(), expire=True)
    assert not calls and result["content_discovery"]["status"] != "complete"
    assert any("discover_time" in value for value in result["content_discovery"]["partial_reasons"])


def test_cancellation_propagates_without_starting_config_requests(monkeypatch):
    with pytest.raises(NestedSchedulerCancelled):
        _run(monkeypatch, row=_config(), cancel=True)


def test_disk_failure_is_partial_and_does_not_change_pair_verdict(monkeypatch):
    def fail(**kwargs):
        raise OSError("owned QA disk unavailable")

    monkeypatch.setattr(config_discover, "DiskJSONDocument", fail)
    result, calls = _run(monkeypatch, row=_config())
    assert not calls and result["content_discovery"]["status"] != "complete"
    assert result["provided_credentials_ok"] is True
    assert any("storage_failure" in value for value in result["content_discovery"]["partial_reasons"])


@pytest.mark.parametrize(
    "status,body,unsupported",
    [
        (500, b"invalid config entry kind: proxy-defaults", True),
        (400, b"invalid config entry kind: proxy-defaults", True),
        (500, b"server unavailable", False),
        (400, b"invalid config entry kind: other-kind", False),
    ],
)
def test_product_rejected_kind_is_unsupported_only_with_exact_diagnostic(monkeypatch, status, body, unsupported):
    result, _ = _run(monkeypatch, status=status, error_body=body)
    report = result["content_discovery"]
    row = next(r for r in report["sources"] if r["id"] == "consul.config_entries.proxy-defaults")
    assert row["unsupported"] is unsupported
    assert row["read"] == 0 and not row["complete"] and report["status"] != "complete"


def test_configuration_findings_keep_full_value_and_place_in_saved_text_and_json(monkeypatch):
    secret = "qa-consul-unmasked-secret!" + "λ" * 100
    result, _ = _run(monkeypatch, row=_config(Config={"password": secret}))
    lines = list(render_discovery("consul", result))
    text = "\n".join(lines)
    encoded = "".join(iter_json_chunks(result))
    assert "\x1b" not in text + encoded and "DiskBackedText(" not in text + encoded
    findings = json.loads(encoded)["content_discovery"]["findings"]
    assert len(findings) == 1 and findings[0]["value"] == secret
    assert json.dumps(secret, ensure_ascii=False) in text
    assert 'Place="' in text and "/v1/config/proxy-defaults/global" in text


@pytest.mark.parametrize("selector", ["service_dump_name", "agent_dump_name", "node_dump_name", "check_dump_id"])
def test_explicit_selected_object_does_not_widen_to_global_config_entries(monkeypatch, selector):
    result, calls = _run(monkeypatch, row=_config(), selector=selector)
    assert not calls
    report = result["content_discovery"]
    assert report["status"] == "complete" and not report["findings"]
    assert all(not row["requested"] for row in report["sources"] if row["id"].startswith("consul.config_entries."))


@pytest.mark.parametrize("kind", config_discover.CONFIG_KINDS)
def test_each_documented_kind_scans_its_complete_model_without_followup_requests(monkeypatch, kind):
    result, calls = _run(monkeypatch, row=_config(Kind=kind), target_kind=kind)
    report = result["content_discovery"]
    assert report["status"] == "complete" and calls == list(config_discover.CONFIG_KINDS)
    assert [f["value"] for f in report["findings"]] == ["qa-consul-config-secret!53"]
    assert "/v1/config/" + kind + "/global" in str(report["findings"][0]["object_path"])
    assert next(r for r in report["sources"] if r["id"] == "consul.config_entries." + kind)["read"] == 1


def test_late_config_cancellation_retains_completed_kv_without_execution(monkeypatch):
    args = SimpleNamespace(discover=True, discover_time=30, dump=True, show_keys=True)
    state = actions.ConsulLifecycleState()
    stopped = False
    ctx = SimpleNamespace(
        host="qa",
        port=8500,
        args=args,
        lifecycle_state=state,
        credential=SimpleNamespace(token="owned-qa-token", username=None, password=None),
        cancelled=lambda: stopped,
    )
    prior = {
        "host": "qa",
        "port": 8500,
        "is_consul": True,
        "status": "valid_credentials",
        "provided_credentials_ok": True,
    }

    def legacy(_ctx, _options, *, run_deep_checks):
        assert run_deep_checks
        c = state.discovery_collector
        c.declare_sources("kv_values")
        with c.source_attempt("consul.kv_values") as source:
            c.add("selected/key", {"password": "qa-completed-kv-before-cancel!42"})
            source.accept()
        return dict(prior)

    def cancel_new_phase(_ctx, _state, collector, **kwargs):
        nonlocal stopped
        stopped = True
        collector.allowed()
        raise AssertionError("cancel failed to stop")

    def no_execute(*a, **k):
        raise AssertionError("execution called after cancellation")

    monkeypatch.setattr(actions, "_consul_lifecycle_call", legacy)
    monkeypatch.setattr(config_discover, "discover_config_entries", cancel_new_phase)
    monkeypatch.setattr(execution, "collect", no_execute)
    spec = stage.build_consul_spec(args)
    assert spec.data is not None
    result = spec.data(ctx, AuditRecord.from_mapping(prior, module="consul"))
    report = result.to_dict()["content_discovery"]
    assert report["status"] == "partial"
    assert [f["value"] for f in report["findings"]] == ["qa-completed-kv-before-cancel!42"]
    assert any("cancelled" in r for r in report["partial_reasons"])


def test_cancellation_before_a_completed_deep_record_is_not_swallowed(monkeypatch):
    args = SimpleNamespace(discover=True, discover_time=30, dump=True)
    state = actions.ConsulLifecycleState()
    ctx = SimpleNamespace(args=args, lifecycle_state=state)

    def cancel(*args, **kwargs):
        raise NestedSchedulerCancelled("before completed data")

    monkeypatch.setattr(actions, "collect_consul_data", cancel)
    spec = stage.build_consul_spec(args)
    assert spec.data is not None
    with pytest.raises(NestedSchedulerCancelled):
        spec.data(ctx, AuditRecord.from_mapping({"host": "qa", "port": 8500}, module="consul"))
