"""Actual probe outputs keep actor scope; optional action states stay separate.

All HTTP replies are local fixtures. Identity/base records are controlled
carrier contexts, not credential-verifier evidence. No network/action executes.
"""

from __future__ import annotations

import json

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.cli_args import parse_args
from redposture_core.console import Console
from redposture_core.modules.elastic import actions as elastic
from redposture_core.modules.elastic.stage import build_elastic_spec
from redposture_core.modules.grafana import actions as grafana
from redposture_core.modules.rabbitmq import actions as rabbitmq
from redposture_core.modules.rabbitmq.stage import build_rabbitmq_spec
from redposture_core.stage_runtime import AuditCommandRunner, AuditCredentialRun
from tests.test_rabbitmq import FakePool, client, response


def _actor_ledger(module, factory, produced, selected):
    """Use the real configured detail projection; execute no auth/data hook."""
    args = parse_args([module, "-t", "qa.invalid:1234"])
    spec = factory(args)
    runner = AuditCommandRunner(args=args, spec=spec, logger=None, console=Console(no_color=True))
    base = {"host": "qa.invalid", "port": 1234, "status": "valid_credentials", "provided_credentials_ok": True}
    records = [AuditRecord.from_mapping({**base, **value}, module=module) for value in produced]
    history = [
        (AuditCredentialRun("same", "qa-password-" + str(i), source="provided"), value)
        for i, value in enumerate(records)
    ]
    chosen = AuditRecord.from_mapping({**base, **selected}, module=module)
    public = json.loads(json.dumps(runner._with_attempted_credentials(chosen, history, force=True).to_dict()))
    assert [(row["username"], row["password"]) for row in public["attempted_credentials"]] == [
        ("same", "qa-password-" + str(i)) for i in range(len(produced))
    ]
    return public, [record.to_dict() for record in records]


@pytest.mark.parametrize("scenario", ["known_vs_unknown", "empty_and_unrequested"])
def test_elastic_nested_scope_and_parse_observations_remain_owned(monkeypatch, scenario):
    calls = []

    def produce(mode, actor):
        def request(_host, _port, path, *_args, **kwargs):
            assert kwargs["headers"] == {"Authorization": actor}
            calls.append((actor, path))
            if mode == "unknown":
                return 403, b'{"error":"unavailable catalogue scope"}', {}, None
            if path.startswith("/_resolve/index/"):
                names = [] if mode == "empty" else [{"name": "qa-owned"}]
                return 200, json.dumps({"indices": names}).encode(), {}, None
            if "/_search?" in path:
                return 200, b'{"hits":{"hits":[]}}', {}, None
            if path.startswith("/_cluster/health"):
                return 200, b'{"cluster_name":"qa","status":"green"}', {}, None
            if path.startswith("/_nodes"):
                return 200, b'{"nodes":{}}', {}, None
            if path in {"/_plugins/_security/api/internalusers", "/_security/user"}:
                return 200, b"{}", {}, None
            raise AssertionError(path)

        monkeypatch.setattr(elastic, "_elastic_request", request)
        return elastic._probe_credential_resource_access(
            "qa.invalid",
            9200,
            1,
            scheme="http",
            insecure=False,
            ca_file=None,
            auth_headers={"Authorization": actor},
            vendor="opensearch",
        )

    modes = ["known", "unknown"] if scenario == "known_vs_unknown" else ["empty", "unknown", None]
    produced = [produce(mode, "actor-" + str(i)) if mode else {} for i, mode in enumerate(modes)]
    selected = produce("known", "selected-actor")
    public, originals = _actor_ledger("elastic", build_elastic_spec, produced, selected)
    for index, mode in enumerate(modes):
        attempt = public["attempted_credentials"][index]
        if mode is None:
            assert "credential_documents_scope" not in originals[index]
            assert "credential_documents_scope" not in attempt
            assert "credential_resource_diagnostics" not in attempt
            continue
        scope = attempt["credential_documents_scope"]
        assert scope == originals[index]["credential_documents_scope"]
        assert scope["catalogue_known"] is (mode != "unknown")
        assert scope["exhaustive_visible"] is (mode == "known")
        assert scope["global_access_inferred"] is False
        if mode == "unknown":
            diagnostics = attempt["credential_resource_diagnostics"]["documents"]
            assert diagnostics == originals[index]["credential_resource_diagnostics"]["documents"]
            assert diagnostics and all(row["response_valid"] is False for row in diagnostics)
        else:
            # Successful reads have no unknown-resource diagnostic. Absence
            # must survive projection instead of borrowing another actor's.
            assert "credential_resource_diagnostics" not in originals[index]
            assert "credential_resource_diagnostics" not in attempt
    assert public["credential_documents_scope"] == selected["credential_documents_scope"]
    assert any(actor.startswith("actor-") for actor, _ in calls)


@pytest.mark.parametrize("scenario", ["allowed_denied", "unknown_denied"])
def test_rabbitmq_admin_outcome_keeps_actual_actor_none_and_false(scenario):
    modes = ["allowed", "denied"] if scenario == "allowed_denied" else ["unknown", "denied"]
    expected = {"allowed": (True, "ok"), "denied": (False, "denied"), "unknown": (None, "unexpected_response")}

    def produce(mode, actor_index):
        reply = response(data=[]) if mode == "allowed" else response(403 if mode == "denied" else 503)
        pool = FakePool([reply])
        actual = client(pool, username="same", password="qa-password-" + str(actor_index))
        result = rabbitmq.check_admin(actual)
        assert len(pool.calls) == 1 and pool.calls[0]["method"] == "GET"
        assert "/api/users?" in pool.calls[0]["url"]
        assert result["admin"] is expected[mode][0]
        assert result["admin_evidence"]["outcome"] == expected[mode][1]
        return result

    produced = [produce(mode, i) for i, mode in enumerate(modes)] + [{}]
    selected = produce("allowed", 99)
    public, originals = _actor_ledger("rabbitmq", build_rabbitmq_spec, produced, selected)
    for i, mode in enumerate(modes):
        attempt = public["attempted_credentials"][i]
        assert attempt["admin"] is expected[mode][0]
        assert attempt["admin_evidence"] == originals[i]["admin_evidence"]
        assert attempt["admin_evidence"]["outcome"] == expected[mode][1]
    assert "admin_evidence" not in public["attempted_credentials"][-1]
    assert "admin" not in public["attempted_credentials"][-1]
    assert public["admin"] is True and public["admin_evidence"]["outcome"] == "ok"


@pytest.mark.parametrize("case", ["create_denied", "create_transport", "probe_succeeded_cleanup_failed"])
def test_grafana_requested_probe_create_proxy_and_cleanup_states_stay_independent(monkeypatch, case):
    calls = []

    def request(_host, _port, path, _timeout, *, method="GET", headers=None, data=None):
        calls.append((method, path))
        assert (headers or {}).get("Authorization") == "Basic controlled-actor"
        if method == "POST":
            payload = json.loads(data)
            assert payload["name"].startswith("redposture-egress-") and payload["isDefault"] is False
            if case == "create_transport":
                raise TimeoutError("controlled creation timeout")
            if case == "create_denied":
                return 403, '{"message":"permission denied"}', {}
            return (
                201,
                json.dumps({"datasource": {"id": 17, "uid": "owned-qa-datasource", "name": payload["name"]}}),
                {},
            )
        if method == "DELETE":
            assert path == "/api/datasources/uid/owned-qa-datasource"
            return 503, "controlled cleanup unavailable", {}
        assert path == "/api/datasources/proxy/uid/owned-qa-datasource/metrics"
        return 200, "qa_metric 1\n", {}

    monkeypatch.setattr(grafana, "_http_request", request)
    result = grafana._run_temp_prometheus_check(
        "qa.invalid",
        3000,
        1,
        "Basic controlled-actor",
        "http://owned.qa.invalid:9090/metrics",
    )
    public = json.loads(json.dumps(AuditRecord.from_mapping({"check_results": [result]}, module="grafana").to_dict()))
    probe = public["check_results"][0]
    assert probe["enabled"] is True  # requested helper, not an upstream settings/grant verdict
    if case == "probe_succeeded_cleanup_failed":
        assert probe["create_ok"] is probe["probe_ok"] is True
        assert probe["cleanup_ok"] is False and "controlled cleanup unavailable" in probe["cleanup_error"]
        assert probe["datasource_uid"] == "owned-qa-datasource"
        assert [method for method, _ in calls] == ["POST", "GET", "DELETE"]
    else:
        assert probe["create_ok"] is False
        assert probe["probe_ok"] is probe["cleanup_ok"] is None
        assert calls == [("POST", "/api/datasources")]
        assert probe["create_status"] == (403 if case == "create_denied" else None)
        assert probe["create_error"]
    assert "rce" not in probe and "admin" not in probe
