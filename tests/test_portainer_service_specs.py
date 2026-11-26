"""Returned service specifications are finite, actor-scoped read-only sources."""

from __future__ import annotations

import json
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.discovery_values import DiskBackedText, iter_json_chunks
from redposture_core.scheduler import NestedSchedulerCancelled
from redposture_core.storage_discovery import DiscoveryCollector

SECRET = "qa-service-spec-only!42"
PATH = "/tenant/api/endpoints/2/docker/services"


def context(**overrides):
    args = SimpleNamespace(discover_time=30, timeout=2, endpoint=None, container=None, output_format="json")
    for key, value in overrides.items():
        setattr(args, key, value)
    return SimpleNamespace(host="qa.invalid", port=9443, args=args)


def record(token="actor-one"):
    return {
        "status": "valid_credentials",
        "is_portainer": True,
        "provided_credentials_ok": True,
        "ui": {"endpoint": "https://qa.invalid:9443/tenant", "session_api_key": token},
    }


def service(value=SECRET, **fields):
    return {"ID": "qa-service", "Spec": {"TaskTemplate": {"ContainerSpec": {"Env": ["PASSWORD=" + value]}}}, **fields}


class Pool:
    def __init__(self, routes, *, after=None):
        self.routes, self.after = routes, after
        self.calls = []
        self.closed = False

    def close(self):
        self.closed = True

    def request_stream(self, method, url, *, on_response, on_chunk, **kwargs):
        assert method == "GET"
        assert kwargs["allow_cross_origin_redirects"] is False
        # HttpSessionPool.request_stream defaults to False; the shared info
        # reader relies on that safe default while the service reader sets it.
        assert kwargs.get("preserve_authorization_on_cross_origin", False) is False
        assert kwargs["chunk_size"] <= 65_536
        self.calls.append((urlsplit(url).path, kwargs))
        status, value, *extra = self.routes[urlsplit(url).path]
        options = extra[0] if extra else {}
        headers = options.get("headers", {"Content-Type": "application/json"})
        on_response(status, headers)
        if status == 200:
            chunks = [value] if isinstance(value, bytes) else iter_json_chunks(value)
            for chunk in chunks:
                raw = chunk if isinstance(chunk, bytes) else chunk.encode()
                for offset in range(0, len(raw), 97):
                    on_chunk(raw[offset : offset + 97])
            if self.after:
                self.after()
        return HttpResponse(status, b"", headers, error=options.get("error"), truncated=options.get("truncated", False))


def run(pool, *, ctx=None, inventory=None, prior=None):
    from redposture_core.modules.portainer.service_specs import discover_service_specs

    ctx = ctx or context()
    prior = prior or record()
    collector = DiscoveryCollector("portainer", ctx, prior)
    discover_service_specs(
        ctx,
        prior,
        inventory if inventory is not None else {"environments": {"records": [{"Id": 2, "Name": "prod"}]}},
        collector,
        pool=pool,
    )
    return collector.result()


def rows(report):
    return {row["id"]: row for row in report["sources"]}


def values(report):
    return [str(finding["value"]) for finding in report["findings"]]


def test_exact_value_and_physical_spec_location_without_following_references():
    item = service()
    item["Spec"]["TaskTemplate"]["ContainerSpec"].update(
        Secrets=[{"SecretID": "fake-secret-reference", "SecretName": "password=reference-only!42"}],
        Configs=[{"ConfigID": "fake-config-reference", "ConfigName": "password=config-reference-only!42"}],
    )
    pool = Pool({PATH: (200, [item])})
    report = run(pool)
    assert report["status"] == "complete"
    assert values(report) == [SECRET]
    assert "portainer/environment/2/services[0].Spec.TaskTemplate.ContainerSpec.Env[0]" in str(
        report["findings"][0]["object_path"]
    )
    assert [path for path, _ in pool.calls] == [PATH]
    assert all(row["requested"] == row["read"] == 1 and row["complete"] for row in rows(report).values())
    assert pool.calls[0][1]["headers"] == {"X-API-Key": "actor-one"}


def test_returned_command_labels_and_grouped_credentials_use_shared_detector():
    spec = {
        "Labels": {"database.password": "qa-label-returned!42"},
        "TaskTemplate": {"ContainerSpec": {"Args": ["password=qa-arg-returned!42"]}},
        "oauth": {"client_id": "qa-client", "client_secret": "qa-group-returned!42"},
    }
    report = run(Pool({PATH: (200, [{"ID": "s", "Spec": spec}])}))
    assert report["status"] == "complete"
    assert "qa-label-returned!42" in values(report)
    assert "qa-arg-returned!42" in values(report)
    grouped = [finding for finding in report["findings"] if finding["type"] == "oauth_credentials"]
    assert len(grouped) == 1
    assert json.loads("".join(iter_json_chunks(grouped[0]["value"]))) == {
        "client_id": "qa-client",
        "client_secret": "qa-group-returned!42",
    }


def test_empty_authorized_catalogue_is_complete_and_counts_zero_rows():
    report = run(Pool({PATH: (200, [])}))
    assert report["status"] == "complete" and not report["findings"]
    assert all(row["requested"] == 1 and row["read"] == 0 and row["complete"] for row in rows(report).values())


@pytest.mark.parametrize("status", [401, 403])
def test_denied_service_body_is_never_scanned(status):
    report = run(Pool({PATH: (status, [service("denied-error-body!42")])}))
    assert report["status"] == "unavailable" and not report["findings"]
    assert all(row["denied"] == 1 and row["read"] == 0 and not row["complete"] for row in rows(report).values())


@pytest.mark.parametrize("status", [404, 405, 501])
def test_explicitly_unsupported_service_api_is_not_read_or_complete(status):
    report = run(Pool({PATH: (status, {})}))
    assert not report["findings"]
    assert all(row["unsupported"] and not row["complete"] and row["read"] == 0 for row in rows(report).values())


@pytest.mark.parametrize("state,unsupported", [("inactive", True), ("active", False), ("pending", False)])
def test_503_is_unsupported_only_after_read_only_inactive_swarm_proof(state, unsupported):
    info = "/tenant/api/endpoints/2/docker/info"
    report = run(Pool({PATH: (503, {}), info: (200, {"Swarm": {"LocalNodeState": state}})}))
    service_rows = [row for key, row in rows(report).items() if key != "portainer.swarm_service_support"]
    assert all(row["unsupported"] is unsupported and not row["complete"] for row in service_rows)
    assert (report["status"] == "partial") is (not unsupported)


@pytest.mark.parametrize(
    "payload", [{"password": "error-only!42"}, ["not-a-service"], [{"ID": "s"}], [{"ID": "s", "Spec": None}]]
)
def test_invalid_returned_schema_cannot_claim_complete(payload):
    report = run(Pool({PATH: (200, payload)}))
    assert report["status"] in {"partial", "unavailable"}
    assert all(not row["complete"] for row in rows(report).values())
    assert not report["findings"]


@pytest.mark.parametrize("options", [{"error": "interrupted"}, {"truncated": True}])
def test_completed_spec_survives_transport_failure_without_false_completion(options):
    report = run(Pool({PATH: (200, [service()], options)}))
    assert report["status"] == "partial" and values(report) == [SECRET]
    assert all(not row["complete"] for row in rows(report).values())


def test_closed_env_value_survives_unfinished_spec_and_incomplete_next_string():
    payload = b'[{"ID":"s","Spec":{"TaskTemplate":{"ContainerSpec":{"Env":["PASSWORD=qa-closed-env!42"],"Args":["password=unfinished'
    report = run(Pool({PATH: (200, payload)}))
    assert report["status"] == "partial"
    assert values(report) == ["qa-closed-env!42"]
    assert not any(row["complete"] for row in rows(report).values())


def test_parser_shape_and_media_guards_precede_discovery():
    report = run(Pool({PATH: (200, [service()], {"headers": {"Content-Type": "text/html"}})}))
    assert not report["findings"] and report["status"] == "partial"


@pytest.mark.parametrize("identity", [None, True, "", "bad/service", "bad\nidentity"])
def test_full_spec_without_complete_service_identity_is_not_published(identity):
    item = service()
    if identity is None:
        item.pop("ID")
    else:
        item["ID"] = identity
    report = run(Pool({PATH: (200, [item])}))
    assert not report["findings"] and report["status"] == "partial"
    assert not any(row["complete"] or row["read"] for row in rows(report).values())


def test_late_service_identity_replays_spooled_spec_with_exact_physical_location():
    item = service()
    report = run(Pool({PATH: (200, [{"Spec": item["Spec"], "ID": item["ID"]}])}))
    assert report["status"] == "complete" and values(report) == [SECRET]
    assert "services[0].Spec.TaskTemplate.ContainerSpec.Env[0]" in str(report["findings"][0]["object_path"])


def test_closed_spec_without_late_identity_is_not_retained_after_interruption():
    payload = b'[{"Spec":{"TaskTemplate":{"ContainerSpec":{"Env":["PASSWORD=unverified-service!42"]}}},"ID":"incomplete'
    report = run(Pool({PATH: (200, payload)}))
    assert report["status"] == "partial" and not report["findings"]


@pytest.mark.parametrize(
    "base",
    [
        "https://qa.invalid/tenant?target=other",
        "https://qa.invalid/#other",
        "file:///tmp/local",
        "https://user:pass@qa.invalid/",
    ],
)
def test_invalid_proxy_base_never_requests_other_paths_or_origins(base):
    prior = record()
    prior["ui"]["endpoint"] = base
    pool = Pool({})
    report = run(pool, prior=prior)
    assert not pool.calls and report["status"] == "partial"


def test_server_masks_and_reference_metadata_are_not_returned_plaintext():
    spec = {"Labels": {"password": "********", "token": "<redacted>"}}
    report = run(Pool({PATH: (200, [{"ID": "s", "Spec": spec}])}))
    assert report["status"] == "complete" and not report["findings"]


@pytest.mark.parametrize("selector", ["2", "prod"])
def test_endpoint_selector_is_rechecked_against_same_actor_inventory(selector):
    pool = Pool({PATH: (200, [service()])})
    report = run(
        pool,
        ctx=context(endpoint=selector),
        inventory={"environments": {"records": [{"Id": 1, "Name": "dev"}, {"Id": 2, "Name": "prod"}]}},
    )
    assert report["status"] == "complete" and values(report) == [SECRET]
    assert [path for path, _ in pool.calls] == [PATH]


def test_container_selector_leaves_global_service_spec_source_unrequested():
    pool = Pool({})
    report = run(pool, ctx=context(container="selected-container"))
    assert not pool.calls and not report["findings"]
    assert all(row["requested"] == row["read"] == 0 and not row["complete"] for row in rows(report).values())


def test_ambiguous_endpoint_name_never_expands_to_multiple_environments():
    pool = Pool({})
    report = run(
        pool,
        ctx=context(endpoint="reused-name"),
        inventory={"environments": {"records": [{"Id": 2, "Name": "reused-name"}, {"Id": 3, "Name": "reused-name"}]}},
    )
    assert not pool.calls and not report["findings"]
    assert report["status"] == "partial"
    assert all(row["requested"] == 0 for row in rows(report).values())


@pytest.mark.parametrize("inventory", [{}, {"environments": {"records": [], "status": "endpoint_not_found"}}])
def test_missing_environment_scope_does_not_invent_global_reads(inventory):
    pool = Pool({})
    report = run(pool, inventory=inventory)
    assert not pool.calls and not report["findings"]
    assert report["status"] == "partial"
    assert all(row["requested"] == 0 for row in rows(report).values())


def test_incomplete_environment_catalogue_retains_visible_specs_with_partial_scope():
    report = run(
        Pool({PATH: (200, [service()])}),
        inventory={"environments": {"records": [{"Id": 2}], "partial": True}},
    )
    assert report["status"] == "partial" and values(report) == [SECRET]
    assert any("environment_inventory_incomplete" in reason for reason in report["partial_reasons"])


@pytest.mark.parametrize("endpoint", [True, -1, 0, "2", "2/../../other", None])
def test_untrusted_endpoint_identity_never_enters_a_url(endpoint):
    pool = Pool({})
    report = run(pool, inventory={"environments": {"records": [{"Id": endpoint}]}})
    assert not pool.calls and report["status"] == "partial"


def test_two_actors_keep_independent_headers_and_findings():
    one = Pool({PATH: (200, [service("actor-one-visible!42")])})
    two = Pool({PATH: (403, [service("actor-one-visible!42")])})
    first = run(one, prior=record("first-token"))
    second = run(two, prior=record("second-token"))
    assert values(first) == ["actor-one-visible!42"] and not second["findings"]
    assert one.calls[0][1]["headers"] == {"X-API-Key": "first-token"}
    assert two.calls[0][1]["headers"] == {"X-API-Key": "second-token"}


def test_expired_target_deadline_stops_before_new_source_request():
    ctx = context(discover_time=1)
    ctx.discovery_started_at = 0
    pool = Pool({})
    report = run(pool, ctx=ctx)
    assert not pool.calls and report["status"] == "partial"
    assert "discover_time" in report["partial_reasons"]


def test_large_returned_secret_keeps_full_disk_backed_value():
    secret = "postgres://qa:" + "q" * 90_000 + "@db.invalid/db"
    report = run(Pool({PATH: (200, [{"ID": "s", "Spec": {"Labels": {"dsn": secret}}}])}))
    assert report["status"] == "complete"
    assert len(report["findings"]) == 1
    value = report["findings"][0]["value"]
    assert isinstance(value, DiskBackedText)
    assert "".join(value.iter_text_chunks()) == secret


def test_command_cancellation_keeps_previously_committed_spec_and_incomplete_source():
    from redposture_core.modules.portainer.service_specs import discover_service_specs

    def cancel():
        raise NestedSchedulerCancelled("controlled cancellation")

    pool = Pool({PATH: (200, [service()])}, after=cancel)
    ctx, prior = context(), record()
    collector = DiscoveryCollector("portainer", ctx, prior)
    with pytest.raises(NestedSchedulerCancelled):
        discover_service_specs(ctx, prior, {"environments": {"records": [{"Id": 2}]}}, collector, pool=pool)
    report = collector.result()
    assert values(report) == [SECRET]
    assert report["status"] == "partial" and all(not row["complete"] for row in rows(report).values())


def test_actions_connect_source_only_for_discovery_and_preserve_selected_session(monkeypatch):
    from redposture_core.modules.portainer import actions, service_specs

    calls = []
    monkeypatch.setattr(
        actions.web_panels,
        "enumerate_panel",
        lambda ctx, panel: {**panel, "ui": {**panel["ui"], "inventory": {"environments": {"records": [{"Id": 2}]}}}},
    )
    monkeypatch.setattr(actions, "discover_portainer_sources", lambda *args: None)
    monkeypatch.setattr(service_specs, "discover_service_specs", lambda ctx, panel, inv, collector: calls.append(panel))
    ctx = context(discover=True)
    ctx.lifecycle_state = None
    actions.data_record(ctx, record())
    assert len(calls) == 1 and calls[0]["ui"]["session_api_key"] == "actor-one"
    ctx.args.discover = False
    actions.data_record(ctx, record())
    assert len(calls) == 1
