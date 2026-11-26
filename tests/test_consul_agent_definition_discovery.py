"""Local agent sources stay in the selected actor, scope and disk boundaries."""

from __future__ import annotations

import gzip
import hashlib
import json
import time
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.clients.http_api import HttpResponse
from redposture_core.data_discovery import render_discovery
from redposture_core.discovery_json import DiskJSONDocument
from redposture_core.discovery_values import DiskBackedText, iter_json_chunks
from redposture_core.modules.consul import actions
from redposture_core.scheduler import NestedSchedulerCancelled
from redposture_core.storage_discovery import DiscoveryCollector

SECRET = "qa-consul-agent-secret!83"
URI = "postgres://qa:qa-local-check!84@db.invalid/qa"
ROUTES = {"agent_services": "/v1/agent/services", "agent_checks": "/v1/agent/checks"}


def service(identity="api-instance", **extra):
    return {"ID": identity, "Service": "api", "Meta": {"password": SECRET}, **extra}


def check(identity="service:api-instance", **extra):
    return {"CheckID": identity, "Name": "read only QA", "Output": URI, "Status": "passing", **extra}


def run(
    *,
    body=None,
    code=200,
    response_headers=None,
    family="agent_services",
    key=None,
    selector=None,
    headers=None,
    chunk_size=7,
    fault=None,
    expire=False,
):
    """Exercise the actual producer with controlled framed HTTP responses."""
    from redposture_core.modules.consul.discover import discover_agent_definitions

    requests = []
    selected = {"X-Consul-Token": "qa-selected-actor"} if headers is None else headers

    class Pool:
        def request_stream(self, method, url, *, on_response, on_chunk, **kwargs):
            assert method == "GET"
            assert kwargs["headers"].get("X-Consul-Token") == selected.get("X-Consul-Token")
            assert kwargs["headers"].get("Authorization") == selected.get("Authorization")
            assert not kwargs["follow_redirects_enabled"] and not kwargs["allow_cross_origin_redirects"]
            assert not kwargs["preserve_authorization_on_cross_origin"]
            assert kwargs["chunk_size"] == 65536 and kwargs["timeout"] > 0
            parsed = urlsplit(url)
            assert (parsed.scheme, parsed.netloc) == ("https", "qa:8501")
            path = parsed.path.removeprefix("/mount")
            assert path in ROUTES.values()
            requests.append(path)
            chosen = path == ROUTES[family]
            status = code if chosen else 200
            wire = body if chosen and body is not None else b"{}"
            result_headers = {"Content-Type": "application/json", **(response_headers or {} if chosen else {})}
            on_response(status, result_headers)
            for offset in range(0, len(wire), chunk_size):
                on_chunk(wire[offset : offset + chunk_size])
            if chosen and fault is not None:
                raise fault
            return HttpResponse(status, b"", result_headers)

    ctx = SimpleNamespace(host="qa", port=8501, args=SimpleNamespace(discover_time=30, timeout=5))
    state = actions.ConsulLifecycleState(scheme="https", host="qa", port=8501, base_path="/mount", http=Pool())
    state.auth_headers = {"X-Consul-Token": "stale-other-actor", "Authorization": "Basic stale"}
    collector = DiscoveryCollector("consul", ctx, {"status": "valid_credentials"})
    with collector.source_attempt("consul.kv_values") as prior:
        prior.accept(0)
    if expire:
        collector.deadline = time.monotonic() - 1
    discover_agent_definitions(ctx, state, collector, headers=selected, key=key, object_selector=selector)
    report = collector.result()
    source = next(r for r in report["sources"] if r["id"] == "consul." + family)
    return report, source, requests


def wire(identity, row):
    return json.dumps({identity: row}, ensure_ascii=False).encode()


@pytest.mark.parametrize(
    "family,identity,row,value",
    [
        ("agent_services", "api-instance", service(), SECRET),
        ("agent_checks", "service:api-instance", check(), URI),
    ],
)
def test_complete_native_shaped_object_values_and_original_place(family, identity, row, value):
    report, source, calls = run(family=family, body=wire(identity, row))
    assert report["status"] == "complete"
    assert [f["value"] for f in report["findings"]] == [value]
    assert ROUTES[family] in report["findings"][0]["object_path"]
    assert identity in report["findings"][0]["object_path"]
    assert source["requested"] == source["read"] == 1 and source["complete"]
    assert calls == list(ROUTES.values())


def test_empty_mapping_does_not_count_objects():
    report, source, _ = run()
    assert report["status"] == "complete" and not report["findings"]
    assert source["requested"] == 1 and source["read"] == 0 and source["complete"]


@pytest.mark.parametrize("key,selector", [("strict/key", None), (None, "service_dump_name"), (None, "check_dump_id")])
def test_strict_object_scope_never_expands_into_global_agent_lists(key, selector):
    _, source, calls = run(key=key, selector=selector)
    assert not calls and source["requested"] == source["read"] == 0


@pytest.mark.parametrize("status", [302, 401, 403, 404, 405, 429, 501, 503])
def test_source_failure_does_not_invent_a_read_or_change_identity(status):
    report, source, calls = run(code=status, body=wire("api-instance", service()))
    assert report["status"] != "complete" and not report["findings"]
    assert source["read"] == 0 and not source["complete"]
    assert source["denied"] == int(status in {401, 403})
    assert source["unsupported"] == (status in {404, 405, 501})
    if status == 429:
        assert len(calls) == 1


def test_acl_filtered_result_keeps_accessible_content_and_is_partial():
    report, source, _ = run(
        body=wire("api-instance", service()), response_headers={"X-Consul-Results-Filtered-By-ACLs": "true"}
    )
    assert [f["value"] for f in report["findings"]] == [SECRET]
    assert source["read"] == 1 and source["denied"] == 1 and not source["complete"]
    assert report["status"] == "partial"


@pytest.mark.parametrize(
    "body", [b"[]", b"null", b'"untrusted"', b"<html>login</html>", b'{"api-instance":"not an object"}']
)
def test_untrusted_collection_shape_never_becomes_secrets(body):
    report, source, _ = run(body=body)
    assert report["status"] != "complete" and source["read"] == 0
    assert not report["findings"]


def test_mismatching_instance_identity_is_not_a_valid_configuration_object():
    report, source, _ = run(body=wire("api-instance", service(identity="different")))
    assert report["status"] != "complete" and source["read"] == 0
    assert not report["findings"]


def test_closed_prefix_survives_unfinished_mapping_row():
    prefix = wire("api-instance", service())[:-1]
    report, source, _ = run(body=prefix + b',"late":{"ID":"late","Meta":{"password":"unfinished')
    assert report["status"] == "partial" and source["read"] == 1 and not source["complete"]
    assert [f["value"] for f in report["findings"]] == [SECRET]


def test_duplicate_root_member_cannot_overwrite_first_complete_object():
    first = wire("api-instance", service())[:-1]
    second = wire("api-instance", service(Meta={"password": "second-should-not-overwrite!85"}))[1:]
    report, source, _ = run(body=first + b"," + second)
    assert report["status"] == "partial" and source["read"] == 1
    assert [f["value"] for f in report["findings"]] == [SECRET]


def test_node_only_check_has_no_service_id_requirement():
    row = check(identity="node-check", ServiceID="", ServiceName="")
    report, source, _ = run(family="agent_checks", body=wire("node-check", row))
    assert report["status"] == "complete" and source["read"] == 1
    assert [f["value"] for f in report["findings"]] == [URI]


def test_missing_definition_and_neutral_fields_do_not_invent_hidden_secrets():
    row = {"CheckID": "node-check", "Status": "passing", "Notes": "", "Output": "", "Interval": "10s", "ServiceID": ""}
    report, source, _ = run(family="agent_checks", body=wire("node-check", row))
    assert report["status"] == "complete" and source["read"] == 1 and not report["findings"]


@pytest.mark.parametrize("selected", [{}, {"Authorization": "Basic cWE6b3du"}, {"X-Consul-Token": "only-selected"}])
def test_anonymous_basic_or_token_context_never_borrows_stale_actor(selected):
    report, _, calls = run(body=wire("api-instance", service()), headers=selected)
    assert report["status"] == "complete" and calls == list(ROUTES.values())


@pytest.mark.parametrize("chunk_size", [1, 7, 65536])
def test_utf8_boundaries_keep_exact_completed_value(chunk_size):
    value = "qa-λ🧪-secret!84"
    report, source, _ = run(body=wire("api-instance", service(Meta={"password": value})), chunk_size=chunk_size)
    assert report["status"] == "complete" and source["read"] == 1
    assert [f["value"] for f in report["findings"]] == [value]


@pytest.mark.parametrize("fault", [None, OSError("owned fixture reset")])
def test_invalid_utf8_tail_keeps_only_completed_prior_row(fault):
    prefix = wire("api-instance", service())[:-1]
    body = prefix + b',"late":{"ID":"late","Meta":{"password":"bad\xfftail"}}}'
    report, source, _ = run(body=body, fault=fault)
    assert report["status"] == "partial" and source["read"] == 1
    assert [f["value"] for f in report["findings"]] == [SECRET]


def test_transport_failure_after_closed_row_keeps_prefix():
    prefix = wire("api-instance", service())[:-1]
    report, source, _ = run(body=prefix, fault=OSError("owned fixture response reset"))
    assert report["status"] == "partial" and source["read"] == 1
    assert [f["value"] for f in report["findings"]] == [SECRET]


@pytest.mark.parametrize("identity", ["node-" + "λ" * 6000, "node-" + "λ" * 80000])
def test_disk_root_identity_matches_separate_inline_or_disk_id_without_str(monkeypatch, identity):
    def materialization_forbidden(_self):
        raise AssertionError("DiskBackedText identity must not use str/repr materialization")

    monkeypatch.setattr(DiskBackedText, "__str__", materialization_forbidden, raising=False)
    report, source, _ = run(body=wire(identity, service(identity=identity)))
    assert report["status"] == "complete" and source["read"] == 1
    finding = report["findings"][0]
    value = finding["value"]
    digest = value.digest if isinstance(value, DiskBackedText) else hashlib.sha256(value.encode()).hexdigest()
    length = value.byte_length if isinstance(value, DiskBackedText) else len(value.encode())
    assert digest == hashlib.sha256(SECRET.encode()).hexdigest() and length == len(SECRET.encode())
    path = finding["object_path"]
    assert isinstance(path, DiskBackedText)
    expected = "$." + ROUTES["agent_services"] + "/" + identity + ".Meta.password"
    # Hash the exact complete Place without joining retained disk text.
    assert path.digest == hashlib.sha256(expected.encode()).hexdigest()
    assert path.byte_length == len(expected.encode())


def test_same_length_different_disk_id_is_rejected_without_secret():
    identity = "node-" + "λ" * 70000
    row = service(identity=identity[:-1] + "μ")
    report, source, _ = run(body=wire(identity, row))
    assert report["status"] != "complete" and source["read"] == 0 and not report["findings"]


def test_disk_value_uses_complete_sha_and_never_string_representation(monkeypatch):
    value = "qa-long-" + "Ab7q_" * 16000 + "λ-end!"

    def materialization_forbidden(_self):
        raise AssertionError("DiskBackedText value must not be stringified")

    monkeypatch.setattr(DiskBackedText, "__str__", materialization_forbidden, raising=False)
    report, source, _ = run(body=wire("api-instance", service(Meta={"password": value})), chunk_size=65536)
    assert source["read"] == 1 and report["status"] == "complete"
    findings = list(report["findings"])
    assert len(findings) == 1 and isinstance(findings[0]["value"], DiskBackedText)
    assert findings[0]["value"].digest == hashlib.sha256(value.encode()).hexdigest()
    assert findings[0]["value"].byte_length == len(value.encode())


def outer_fixture(monkeypatch, *, stop="late", stage_boundary=True, capture=None):
    """Use actual collect_consul_data and the existing stage.data guard."""
    from redposture_core.modules.consul import discover as producer
    from redposture_core.modules.consul import execution, stage

    calls = []
    stopped = False
    args = SimpleNamespace(discover=True, discover_time=30, timeout=5, dump=True)

    class Pool:
        def request_stream(self, method, url, *, on_response, on_chunk, **kwargs):
            nonlocal stopped
            assert method == "GET" and kwargs["headers"]["X-Consul-Token"] == "own-selected"
            path = urlsplit(url).path
            calls.append(path)
            assert path == "/v1/agent/services", "no second new-source GET after cancellation"
            on_response(200, {"Content-Type": "application/json"})
            prefix = wire("api-instance", service())[:-1]
            on_chunk(prefix + b',"unfinished":{"ID":"unfinished","Meta":{"password":"prefix')
            if stop == "keyboard":
                raise KeyboardInterrupt
            stopped = True
            raise NestedSchedulerCancelled("owned new agent source cancelled")

    state = actions.ConsulLifecycleState(scheme="http", host="qa", port=8500, http=Pool())
    ctx = SimpleNamespace(
        host="qa",
        port=8500,
        args=args,
        lifecycle_state=state,
        credential=SimpleNamespace(token="own-selected", username=None, password=None),
        cancelled=lambda: stopped,
        debug_emit=lambda *_: None,
    )
    prior = {
        "host": "qa",
        "port": 8500,
        "is_consul": True,
        "status": "valid_credentials",
        "provided_credentials_ok": True,
    }

    def legacy(call_ctx, options, *, run_deep_checks):
        assert call_ctx is ctx and run_deep_checks
        if stop == "early":
            raise NestedSchedulerCancelled("owned existing key source cancelled")
        collector = state.discovery_collector
        assert collector is not None
        with collector.source_attempt("consul.kv_values") as evidence:
            evidence.accept()
            collector.add("kv/known/password", "qa-completed-kv!51", charge=False, field_name="password")
        return {
            **prior,
            "kv_dump_items": [{"key": "known/password", "value": "qa-completed-kv!51"}],
            "kv_dump_error": None,
        }

    def existing_config(_ctx, _state, collector, **kwargs):
        with collector.source_attempt("consul.config_entries.proxy-defaults") as evidence:
            if stop == "config":
                raise NestedSchedulerCancelled("owned existing config source cancelled")
            evidence.accept()
            collector.add(
                "config/proxy-defaults/global/password", "qa-completed-config!52", charge=False, field_name="password"
            )

    def forbidden_execution(*_args, **_kwargs):
        raise AssertionError("cancelled data must never enter execution.collect")

    monkeypatch.setattr(actions, "_consul_lifecycle_call", legacy)
    monkeypatch.setattr(producer, "discover_config_entries", existing_config)
    monkeypatch.setattr(execution, "collect", forbidden_execution)
    spec = stage.build_consul_spec(args)
    assert spec.data is not None
    record = AuditRecord.from_mapping(prior, module="consul", service="consul")
    if capture is not None:
        capture.update(state=state, calls=calls)
    if stage_boundary:
        return spec.data(ctx, record), state, calls
    return actions.collect_consul_data(ctx, record, spec.host_stage_options), state, calls


def test_actual_outer_stage_late_cancel_preserves_completed_kv_and_config(monkeypatch):
    record, state, calls = outer_fixture(monkeypatch)
    result = record.to_dict()
    assert calls == [ROUTES["agent_services"]]
    assert result["provided_credentials_ok"] is True and result["kv_dump_error"] is None
    assert result["kv_dump_items"] == [{"key": "known/password", "value": "qa-completed-kv!51"}]
    report = result["content_discovery"]
    assert report["status"] == "partial"
    values = [f["value"] for f in report["findings"]]
    assert "qa-completed-kv!51" in values and "qa-completed-config!52" in values
    assert set(values) <= {"qa-completed-kv!51", "qa-completed-config!52", SECRET}
    rows = {r["id"]: r for r in report["sources"]}
    assert rows["consul.agent_services"]["requested"] == 1 and not rows["consul.agent_services"]["complete"]
    assert rows["consul.agent_checks"]["requested"] == 0
    assert state.deep_record is not None


def test_actual_outer_collect_keeps_partial_in_state_when_new_phase_raises(monkeypatch):
    # collect_consul_data intentionally propagates NestedSchedulerCancelled;
    # its existing finally saves the report for stage.data's bounded catch.
    captured = {}
    with pytest.raises(NestedSchedulerCancelled):
        outer_fixture(monkeypatch, stage_boundary=False, capture=captured)
    state = captured["state"]
    assert captured["calls"] == [ROUTES["agent_services"]]
    assert state.deep_record["provided_credentials_ok"] is True and state.deep_record["kv_dump_error"] is None
    report = state.deep_record["content_discovery"]
    assert report["status"] == "partial"
    values = [f["value"] for f in report["findings"]]
    assert "qa-completed-kv!51" in values and "qa-completed-config!52" in values


def test_existing_key_phase_cancellation_still_propagates(monkeypatch):
    with pytest.raises(NestedSchedulerCancelled):
        outer_fixture(monkeypatch, stop="early")


def test_existing_config_phase_cancel_does_not_start_new_agent_reads(monkeypatch):
    record, _, calls = outer_fixture(monkeypatch, stop="config")
    assert not calls and record.to_dict()["content_discovery"]["status"] != "complete"


def test_hard_keyboard_interrupt_still_propagates(monkeypatch):
    with pytest.raises(KeyboardInterrupt):
        outer_fixture(monkeypatch, stop="keyboard")


def test_new_reader_disk_failure_is_partial_without_actor_verdict(monkeypatch):
    from redposture_core.modules.consul import discover as producer

    def fail(**_kwargs):
        raise OSError("owned agent reader disk unavailable")

    monkeypatch.setattr(producer, "DiskJSONDocument", fail)
    report, source, _ = run(body=wire("api-instance", service()))
    assert report["status"] != "complete" and source["read"] == 0 and source["denied"] == 0
    assert not report["findings"] and not source["complete"]


def test_disk_failure_after_first_closed_row_preserves_that_row(monkeypatch):
    from redposture_core.modules.consul import discover as producer

    prefix = wire("api-instance", service())[:-1]
    limit = len(prefix)

    class FailAfterPrefix(DiskJSONDocument):
        received = 0

        def feed(self, chunk):
            super().feed(chunk)
            self.received += len(chunk)
            if self.received >= limit:
                raise OSError("owned spool failed after closed first row")

    monkeypatch.setattr(producer, "DiskJSONDocument", FailAfterPrefix)
    report, source, _ = run(body=prefix + b',"late":{"ID":"late","Meta":{"password":"never-complete')
    assert report["status"] == "partial" and source["read"] == 1 and not source["complete"]
    assert [f["value"] for f in report["findings"]] == [SECRET]


def test_expired_source_deadline_declares_sources_without_requests():
    report, source, calls = run(body=wire("api-instance", service()), expire=True)
    assert not calls and source["requested"] == source["read"] == 0
    assert report["status"] != "complete" and any("discover_time" in r for r in report["partial_reasons"])


def test_timeout_after_closed_prefix_keeps_completed_values():
    prefix = wire("api-instance", service())[:-1]
    report, source, _ = run(body=prefix, fault=TimeoutError("owned response deadline"))
    assert report["status"] == "partial" and source["read"] == 1 and not source["complete"]
    assert [f["value"] for f in report["findings"]] == [SECRET]


@pytest.mark.parametrize("halt", ["config429", "deadline", "actual_cancel"])
def test_actual_config_phase_halt_retains_kv_and_never_starts_new_agent_gets(monkeypatch, halt):
    from redposture_core.modules.consul import execution, stage

    requests = []
    stopped = False
    args = SimpleNamespace(discover=True, discover_time=30, timeout=5, dump=True)

    class Pool:
        def request_stream(self, method, url, *, on_response, on_chunk, **kwargs):
            assert method == "GET"
            assert kwargs["headers"]["X-Consul-Token"] == "own-selected"
            path = urlsplit(url).path
            requests.append(path)
            assert path == "/v1/config/proxy-defaults", "halt forbids additional config or agent source GETs"
            on_response(429, {"Content-Type": "text/plain"})
            on_chunk(b"owned fixture rate limited")
            return HttpResponse(429, b"", {"Content-Type": "text/plain"})

    state = actions.ConsulLifecycleState(scheme="http", host="qa", port=8500, http=Pool())
    ctx = SimpleNamespace(
        host="qa",
        port=8500,
        args=args,
        lifecycle_state=state,
        credential=SimpleNamespace(token="own-selected", username=None, password=None),
        cancelled=lambda: stopped,
        debug_emit=lambda *_: None,
    )
    prior = {
        "host": "qa",
        "port": 8500,
        "is_consul": True,
        "status": "valid_credentials",
        "provided_credentials_ok": True,
    }

    def legacy(call_ctx, options, *, run_deep_checks):
        nonlocal stopped
        assert call_ctx is ctx and run_deep_checks
        collector = state.discovery_collector
        with collector.source_attempt("consul.kv_values") as evidence:
            evidence.accept()
            collector.add("kv/known/password", "qa-completed-kv!51", charge=False, field_name="password")
        if halt == "deadline":
            collector.deadline = time.monotonic() - 1
        if halt == "actual_cancel":
            stopped = True
        return {
            **prior,
            "kv_dump_items": [{"key": "known/password", "value": "qa-completed-kv!51"}],
            "kv_dump_error": None,
        }

    def no_execution(call_ctx, payload, lifecycle):
        assert halt != "actual_cancel", "cancelled source must skip later execution adapter"
        assert call_ctx is ctx and lifecycle is state
        return payload

    monkeypatch.setattr(actions, "_consul_lifecycle_call", legacy)
    monkeypatch.setattr(execution, "collect", no_execution)
    # Use actual existing config-entry reader; no monkeypatch of its429 logic.
    spec = stage.build_consul_spec(args)
    assert spec.data is not None
    result = spec.data(ctx, AuditRecord.from_mapping(prior, module="consul", service="consul")).to_dict()
    assert result["provided_credentials_ok"] is True and result["kv_dump_error"] is None
    assert result["kv_dump_items"] == [{"key": "known/password", "value": "qa-completed-kv!51"}]
    report = result["content_discovery"]
    assert report["status"] == "partial" and [f["value"] for f in report["findings"]] == ["qa-completed-kv!51"]
    rows = {r["id"]: r for r in report["sources"]}
    for family in ROUTES:
        row = rows["consul." + family]
        assert row["requested"] == row["read"] == row["denied"] == 0 and not row["complete"]
    assert requests == (["/v1/config/proxy-defaults"] if halt == "config429" else [])


@pytest.mark.parametrize("identity", ["", "bad\nidentity", "bad\x1bidentity"])
def test_invalid_root_identity_does_not_publish_its_value(identity):
    report, source, _ = run(body=wire(identity, service(identity=identity)))
    assert report["status"] != "complete" and source["read"] == 0 and not report["findings"]


def test_full_plain_text_and_json_keep_value_place_and_no_ansi():
    value = 'qa-secret-λ\\tail"!'
    report, source, _ = run(body=wire("api-instance", service(Meta={"password": value})))
    assert source["read"] == 1 and report["status"] == "complete"
    record = {"host": "qa", "port": 8500, "content_discovery": report}
    text = "\n".join(render_discovery("consul", record))
    raw = "".join(iter_json_chunks(record))
    decoded = json.loads(raw)
    assert decoded["content_discovery"]["findings"][0]["value"] == value
    assert json.dumps(value, ensure_ascii=False) in text
    assert "/v1/agent/services" in text and "api-instance" in text and "Meta.password" in text
    assert "\x1b" not in raw + text and "DiskBackedText(" not in raw + text and "InlineDiskText(" not in raw + text


@pytest.mark.parametrize("chunk_size", [1, 7, 65536])
def test_http_gzip_agent_mapping_uses_bounded_decoded_json(chunk_size):
    body = wire("api-instance", service())
    report, source, _ = run(
        body=gzip.compress(body), response_headers={"cOnTeNt-EnCoDiNg": "GZip"}, chunk_size=chunk_size
    )
    assert report["status"] == "complete" and source["read"] == 1
    assert [f["value"] for f in report["findings"]] == [SECRET]


@pytest.mark.parametrize("damage", ["crc", "eof", "trailing"])
def test_bad_http_gzip_retains_closed_prefix_but_never_claims_complete(damage):
    body = wire("api-instance", service())
    compressed = gzip.compress(body)
    if damage == "crc":
        compressed = compressed[:-8] + bytes([compressed[-8] ^ 1]) + compressed[-7:]
    elif damage == "eof":
        compressed = compressed[:-8]
    else:
        compressed += b"unexpected-trailing-bytes"
    report, source, _ = run(body=compressed, response_headers={"Content-Encoding": "gzip"}, chunk_size=65536)
    assert report["status"] == "partial" and source["read"] == 1 and not source["complete"]
    assert [f["value"] for f in report["findings"]] == [SECRET]


def test_http_gzip_unfinished_json_child_is_not_promoted_on_eof():
    prefix = wire("api-instance", service())[:-1]
    body = prefix + b',"late":{"ID":"late","Meta":{"password":"unfinished'
    report, source, _ = run(body=gzip.compress(body)[:-8], response_headers={"Content-Encoding": "gzip"})
    assert report["status"] == "partial" and source["read"] == 1 and not source["complete"]
    assert [f["value"] for f in report["findings"]] == [SECRET]


@pytest.mark.parametrize("encoding", ["br", "gzip, br"])
def test_unsupported_http_encoding_is_partial_without_plaintext_guessing(encoding):
    report, source, _ = run(body=wire("api-instance", service()), response_headers={"Content-Encoding": encoding})
    assert report["status"] == "partial" and source["read"] == 0 and not source["complete"]
    assert not report["findings"] and source["denied"] == 0


def test_large_http_gzip_expansion_is_portioned_and_counts_decoded_content(monkeypatch):
    from redposture_core.modules.consul import discover as producer

    value = "qa-gzip-" + "Ab7q_" * 220000 + "λ-tail!"
    body = wire("api-instance", service(Meta={"password": value}))
    portions = []

    class CheckedDocument(DiskJSONDocument):
        def feed(self, chunk):
            portions.append(len(chunk))
            assert len(chunk) <= 65536
            super().feed(chunk)

    monkeypatch.setattr(producer, "DiskJSONDocument", CheckedDocument)
    report, source, _ = run(body=gzip.compress(body), response_headers={"Content-Encoding": "gzip"}, chunk_size=65536)
    assert report["status"] == "complete" and source["read"] == 1 and max(portions) <= 65536
    found = report["findings"][0]["value"]
    assert isinstance(found, DiskBackedText) and found.digest == hashlib.sha256(value.encode()).hexdigest()
    assert found.byte_length == len(value.encode())
    assert report["bytes_read"] == len(body) + 2  # decoded services JSON plus empty checks {}
    assert len(value.encode()) <= report["bytes_inspected"] < report["bytes_read"]
