"""Read-only node configuration uses the confirmed Jenkins actor and scope."""

from __future__ import annotations

import gzip
import json
import time
from types import SimpleNamespace
from typing import Any
from urllib.parse import quote

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.modules.jenkins import actions
from redposture_core.modules.jenkins.discover_agents import discover_agent_configs
from redposture_core.storage_discovery import DiscoveryCollector

URI = "postgres://qa:agent-config!42@db.invalid/qa"
PASSWORD = "jenkins-agent-env!42"


def agent_xml(name="qa agent ü", *, password=PASSWORD, uri=URI):
    return (
        '<?xml version="1.1" encoding="UTF-8"?><slave><name>' + name + "</name>"
        "<description>Unconnected QA agent</description><nodeProperties>"
        '<hudson.slaves.EnvironmentVariablesNodeProperty><envVars serialization="custom">'
        "<tree-map><default/><int>3</int>"
        "<string>DB_PASSWORD</string><string>" + password + "</string>"
        "<string>DB_URI</string><string>" + uri + "</string>"
        "<string>PUBLIC_HOST</string><string>db.invalid</string>"
        "</tree-map></envVars></hudson.slaves.EnvironmentVariablesNodeProperty>"
        "</nodeProperties></slave>"
    ).encode()


class Pool:
    def __init__(self):
        self.calls = []
        self.name = "qa agent ü"
        self.xml = agent_xml()
        self.chunk_size = 13
        self.catalogue: dict[str, Any] = {
            "_class": "hudson.model.ComputerSet",
            "computer": [
                {"_class": "hudson.slaves.SlaveComputer", "displayName": self.name, "offline": True, "numExecutors": 1}
            ],
        }

    def body(self, url):
        if "/api/json?tree=jobs" in url:
            return b'{"jobs":[]}', "application/json"
        if "/computer/api/json" in url:
            return json.dumps(self.catalogue).encode(), "application/json"
        assert url.endswith("/computer/" + quote(self.name, safe="") + "/config.xml"), url
        return self.xml, "application/xml"

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        assert method == "GET"
        body, media = self.body(url)
        return HttpResponse(200, body, {"Content-Type": media})

    def request_stream(self, method, url, *, on_response, on_chunk, **kwargs):
        self.calls.append((method, url, kwargs))
        assert method == "GET"
        assert kwargs["allow_cross_origin_redirects"] is False
        body, media = self.body(url)
        on_response(200, {"Content-Type": media})
        for offset in range(0, len(body), self.chunk_size):
            on_chunk(body[offset : offset + self.chunk_size])
        return HttpResponse(200, b"", {"Content-Type": media})


def context(**options):
    return SimpleNamespace(
        args=SimpleNamespace(discover=True, discover_time=30, timeout=1, show_jobs=True, **options),
        credential=None,
        host="qa.invalid",
        port=8080,
    )


def discover(monkeypatch, pool, **options):
    monkeypatch.setattr(actions, "_client", lambda _ctx: actions.ScopedHttpClient(pool, 1024 * 1024))
    return actions.data_record(
        context(**options),
        {
            "is_jenkins": True,
            "status": "open_no_auth",
            "api_endpoint": "http://qa.invalid/ci",
        },
    )


def test_default_discovery_reads_actual_agent_configuration_and_paired_env(monkeypatch):
    pool = Pool()
    result = discover(monkeypatch, pool)
    report = result["content_discovery"]
    assert {finding["value"] for finding in report["findings"]} == {PASSWORD, URI}
    assert report["status"] == "complete"
    rows = {row["id"]: row for row in report["sources"]}
    assert rows["jenkins.agent_configs"]["read"] == 1
    assert rows["jenkins.agent_configs"]["complete"] is True
    assert sum(url.endswith("/config.xml") for _, url, _ in pool.calls) == 1
    assert all(method == "GET" for method, _, _ in pool.calls)


def direct(pool, *, ctx=None, prior=None):
    ctx = ctx or context()
    prior = prior or {"is_jenkins": True, "status": "open_no_auth"}
    collector = DiscoveryCollector("jenkins", ctx, prior)
    discover_agent_configs(
        ctx, prior, collector, actions.ScopedHttpClient(pool, 1024 * 1024), "http://qa.invalid/ci", None
    )
    return collector.result()


@pytest.mark.parametrize("size", [1, 2, 7, 65536])
def test_unicode_values_and_node_names_survive_every_wire_boundary(size):
    pool = Pool()
    pool.chunk_size = size
    pool.xml = agent_xml(password="полный-пароль-ä!42")
    report = direct(pool)
    assert {f["value"] for f in report["findings"]} == {"полный-пароль-ä!42", URI}
    assert report["status"] == "complete"
    assert all("/computer/qa%20agent%20%C3%BC/config.xml" in f["object_path"] for f in report["findings"])


class FaultPool(Pool):
    def __init__(self, *, status=200, media="application/xml", body=None, error=None, truncated=False, encoding=""):
        super().__init__()
        self.status, self.media = status, media
        self.xml = self.xml if body is None else body
        self.error, self.truncated, self.encoding = error, truncated, encoding

    def request_stream(self, method, url, *, on_response, on_chunk, **kwargs):
        if "/computer/api/json" in url:
            return super().request_stream(method, url, on_response=on_response, on_chunk=on_chunk, **kwargs)
        self.calls.append((method, url, kwargs))
        assert method == "GET" and kwargs["allow_cross_origin_redirects"] is False
        headers = {"Content-Type": self.media, "Content-Encoding": self.encoding}
        on_response(self.status, headers)
        for start in range(0, len(self.xml), self.chunk_size):
            on_chunk(self.xml[start : start + self.chunk_size])
        return HttpResponse(self.status, b"", headers, error=self.error, truncated=self.truncated)


@pytest.mark.parametrize("status", [401, 403, 404, 429, 500])
def test_error_body_is_never_a_read_or_a_finding(status):
    report = direct(FaultPool(status=status))
    row = next(r for r in report["sources"] if r["id"] == "jenkins.agent_configs")
    assert row["read"] == 0 and row["complete"] is False
    assert row["denied"] == int(status in {401, 403})
    assert not report["findings"] and report["status"] == "partial"


@pytest.mark.parametrize(
    "body",
    [
        b"<html><name>qa agent \xc3\xbc</name><password>error-only!42</password></html>",
        agent_xml(name="another-agent"),
        b'<!DOCTYPE slave [<!ENTITY x "password=entity!42">]><slave><name>qa agent \xc3\xbc</name>&x;</slave>',
        b"<error><name>qa agent \xc3\xbc</name><password>error-only!42</password></error>",
    ],
)
def test_forged_name_login_error_and_entity_documents_do_not_produce_findings(body):
    report = direct(FaultPool(body=body))
    assert not report["findings"] and report["status"] == "partial"
    row = next(r for r in report["sources"] if r["id"] == "jenkins.agent_configs")
    assert row["read"] == 0 and not row["complete"]


def test_completed_value_survives_unclosed_next_value_without_emitting_its_prefix():
    body = agent_xml().split(b"<string>DB_URI</string>")[0] + b"<string>DB_URI</string><string>postgres://qa:unfinished"
    report = direct(FaultPool(body=body, truncated=True))
    assert [f["value"] for f in report["findings"]] == [PASSWORD]
    assert report["status"] == "partial"


@pytest.mark.parametrize("damaged", [False, True])
def test_gzip_trailer_failure_keeps_closed_values(damaged):
    compressed = gzip.compress(agent_xml())
    if damaged:
        compressed = compressed[:-8] + bytes([compressed[-8] ^ 0xFF]) + compressed[-7:]
    report = direct(FaultPool(body=compressed, encoding="gzip"))
    assert {f["value"] for f in report["findings"]} == {PASSWORD, URI}
    assert report["status"] == ("partial" if damaged else "complete")


def test_duplicate_catalogue_entries_are_read_once_and_selector_limits_actual_rows():
    pool = Pool()
    pool.catalogue["computer"] *= 3
    report = direct(pool, ctx=context(show_nodes=1))
    assert report["status"] == "complete"
    assert len(report["findings"]) == 2
    assert sum(url.endswith("/config.xml") for _, url, _ in pool.calls) == 1


def test_core_controller_is_unsupported_without_making_a_config_request():
    pool = Pool()
    pool.catalogue["computer"] = [{"_class": "hudson.model.Hudson$MasterComputer", "displayName": "Built-In Node"}]
    report = direct(pool)
    row = next(r for r in report["sources"] if r["id"] == "jenkins.controller_config")
    assert row["unsupported"] is True and row["read"] == 0 and not row["complete"]
    assert not any(url.endswith("/config.xml") for _, url, _ in pool.calls)


def test_unconfirmed_product_and_expired_budget_never_start_new_source_requests():
    pool = Pool()
    report = direct(pool, prior={"is_jenkins": False, "status": "not_service"})
    assert not pool.calls and not report["findings"]
    ctx = context()
    ctx.discovery_started_at = time.monotonic() - 100
    report = direct(pool, ctx=ctx)
    assert not pool.calls and not report["findings"]
    assert report["status"] == "partial"


def test_closed_catalogue_prefix_before_invalid_utf8_still_visits_closed_nodes():
    class BrokenCatalogue(Pool):
        def body(self, url):
            body, media = super().body(url)
            if "/computer/api/json" in url:
                body = body[:-1] + b',"unrelated":"\xff'
            return body, media

    pool = BrokenCatalogue()
    pool.chunk_size = 65536
    report = direct(pool)
    assert {f["value"] for f in report["findings"]} == {PASSWORD, URI}
    assert report["status"] == "partial"
    catalog = next(r for r in report["sources"] if r["id"] == "jenkins.agent_catalog")
    assert catalog["read"] == 0 and not catalog["complete"]


@pytest.mark.parametrize("field", ["_class", "computer"])
def test_duplicate_envelope_fields_never_authorize_follow_on_reads(field):
    class Duplicate(Pool):
        def body(self, url):
            body, media = super().body(url)
            if "/computer/api/json" in url:
                body = body[:-1] + (
                    b',"_class":"hudson.model.ComputerSet"}' if field == "_class" else b',"computer":[]}'
                )
            return body, media

    pool = Duplicate()
    report = direct(pool)
    assert not report["findings"] and report["status"] == "partial"
    assert not any(url.endswith("/config.xml") for _, url, _ in pool.calls)


def test_invalid_catalogue_rows_do_not_claim_complete_source():
    pool = Pool()
    pool.catalogue["computer"].append({"displayName": "not-a-computer"})
    report = direct(pool)
    assert {f["value"] for f in report["findings"]} == {PASSWORD, URI}
    assert report["status"] == "partial"
    catalog = next(r for r in report["sources"] if r["id"] == "jenkins.agent_catalog")
    assert not catalog["complete"]
