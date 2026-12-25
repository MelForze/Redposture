"""Advanced-only offline DTO regressions; provenance is in the fixture README.

These are implementation-derived synthetic bytes, not real API captures. No
service identification, credential verification, or discovery is exercised.
"""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 for offline DTO replay", allow_module_level=True)

from redposture_core.clients.http_api import HttpResponse  # noqa: E402
from redposture_core.inventory_adapters import awx, graylog, splunk, zabbix  # noqa: E402
from redposture_core.inventory_adapters import veeam_enterprise_manager as em  # noqa: E402
from redposture_core.inventory_adapters.common import observe_anonymous_access  # noqa: E402

_FIXTURES = Path(__file__).parent / "fixtures" / "response_resilience" / "inventory"


def test_graylog_elements_and_entities_preserve_visible_rows_without_using_global_total() -> None:
    raw = (_FIXTURES / "graylog-elements.json").read_bytes()
    document = json.loads(raw)
    original = copy.deepcopy(document)
    assert graylog._page_shape(document, array_key="entities", page=1, paginated_response=True)
    rows = graylog._page_entries(document, "entities")
    assert rows == [{"id": "stream-fixture-1", "title": "München 雪", "disabled": False}]
    assert len(rows) == 1  # neither total nor grand_total is the visible count
    legacy = dict(document, entities=document["elements"])
    del legacy["elements"]
    assert graylog._page_entries(legacy, "entities") == rows
    assert graylog._page_shape(legacy, array_key="entities", page=1, paginated_response=True)
    assert document == original
    assert (_FIXTURES / "graylog-elements.json").read_bytes() == raw


@pytest.mark.parametrize("size_key", ["per_page", "perPage"])
def test_graylog_nested_pagination_spellings_keep_exact_rows(size_key: str) -> None:
    document = {
        "pipelines": [{"id": "fixture-pipeline", "title": "line\n雪"}],
        "pagination": {"page": 2, size_key: 50},
    }
    assert graylog._page_shape(document, array_key="pipelines", page=2)
    assert graylog._page_entries(document, "pipelines") == [{"id": "fixture-pipeline", "title": "line\n雪"}]
    assert not graylog._page_shape(document, array_key="pipelines", page=1)


def test_splunk_index_metadata_retains_visible_name_and_exact_total() -> None:
    raw = (_FIXTURES / "splunk-indexes.json").read_bytes()
    response = HttpResponse(status=200, headers={"Content-Type": "application/json"}, body=raw)
    document = splunk._decode(response)
    original = copy.deepcopy(document)
    assert splunk._index_total(document) == 13
    assert document["entry"][0]["name"] == "fixture_索引"
    assert document == original
    assert response.body == raw
    empty = {"entry": [], "paging": {"offset": 0, "perPage": 1, "total": 0}}
    assert splunk._index_total(empty) == 0
    invalid = copy.deepcopy(document)
    invalid["paging"]["total"] = True
    assert splunk._index_total(invalid) is None


def test_enterprise_manager_prefixed_and_default_xml_namespaces_keep_page_count() -> None:
    raw = (_FIXTURES / "em-query.xml").read_bytes()
    default_namespace = raw.replace(b"<e:", b"<").replace(b"</e:", b"</").replace(b"xmlns:e=", b"xmlns=")
    assert b'UID="urn:fixture:1"' in raw
    assert b'UID="urn:fixture:1"' in default_namespace
    variants = [raw, default_namespace]
    for body in variants:
        response = HttpResponse(status=200, headers={"Content-Type": "application/xml"}, body=body)
        root = em._parse_xml(response)
        assert em._count_from_query(root) == 3
        assert root.find(em._TAG + "Refs")[0].attrib == {
            "Type": "BackupServerReference",
            "UID": "urn:fixture:1",
            "Name": "fixture 雪",
        }
        assert response.body == body
    empty = (
        b'<QueryResult xmlns="http://www.veeam.com/ent/v1.0"><Refs/>'
        b'<PagingInfo PageNum="1" PageSize="1" PagesCount="0"/></QueryResult>'
    )
    assert em._count_from_query(em._parse_xml(HttpResponse(status=200, headers={}, body=empty))) == 0


@pytest.mark.parametrize("value,expected", [("0", 0), (0, 0), ("42", 42), (42, 42), (True, None), ("-1", None)])
def test_zabbix_count_dto_distinguishes_numeric_strings_and_booleans(value: object, expected: int | None) -> None:
    document = {"jsonrpc": "2.0", "id": 7, "result": value}
    assert zabbix._count(document) == expected
    assert document == {"jsonrpc": "2.0", "id": 7, "result": value}


def test_awx_count_dto_keeps_metadata_bytes_and_one_bounded_request() -> None:
    raw = '{"count":2,"next":"?page=2","previous":null,"results":[{"id":1,"name":"fixture 雪"}]}'.encode()
    response = HttpResponse(status=200, headers={"Content-Type": "application/json"}, body=raw)

    class Pool:
        calls: list[tuple] = []

        def request_once(self, *args, **kwargs):
            self.calls.append((args, kwargs))
            return response

    pool = Pool()
    state, count, observed = awx._read_collection_count(pool, "https://fixture.invalid", "organizations", {})
    assert (state, count) == ("allowed", 2)
    assert observed is response and observed.body == raw
    assert pool.calls == [
        (
            ("GET", "https://fixture.invalid/api/v2/organizations/?page_size=1"),
            {"headers": {}, "response_size_cap": 65536},
        )
    ]


def test_public_metadata_does_not_replace_operational_anonymous_evidence() -> None:
    result = {"status": "identified", "auth_required": None, "auth": {"status": "unknown"}}
    response = HttpResponse(status=200, headers={}, body=b'{"count":0}')
    observe_anonymous_access(result, response, source="public-metadata")
    assert result == {"status": "identified", "auth_required": None, "auth": {"status": "unknown"}}
    observe_anonymous_access(result, response, source="catalog", operational_read=True)
    assert result["auth_required"] is False
    assert result["auth_required_evidence"] == {"source": "catalog", "reason": "anonymous_operational_read"}
    assert result["auth"] == {"status": "unknown"}
