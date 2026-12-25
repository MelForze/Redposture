"""Advanced-only metamorphic checks for implementation-derived synthetic DTOs.

Fixture provenance remains in fixtures/response_resilience/inventory/README.md.
These relations exercise existing parsers, never identify or contact a product.
"""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
from typing import Any

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 for offline DTO equivalence", allow_module_level=True)

from redposture_core.clients.http_api import HttpResponse  # noqa: E402
from redposture_core.inventory_adapters import graylog, splunk  # noqa: E402
from redposture_core.inventory_adapters import veeam_enterprise_manager as em  # noqa: E402

_FIXTURES = Path(__file__).parent / "fixtures" / "response_resilience" / "inventory"


def _response(body: bytes) -> HttpResponse:
    return HttpResponse(status=200, headers={"Content-Type": "application/json"}, body=body)


def _reverse_fields(value):
    if isinstance(value, dict):
        return {key: _reverse_fields(item) for key, item in reversed(list(value.items()))}
    if isinstance(value, list):
        return [_reverse_fields(item) for item in value]
    return value


def _json_fixture(product):
    filename = "splunk-indexes.json" if product == "splunk" else "graylog-elements.json"
    raw = (_FIXTURES / filename).read_bytes()
    return raw, json.loads(raw)


def _projection(product, body):
    response = _response(body)
    document = splunk._decode(response) if product == "splunk" else graylog._json(response)
    assert response.body == body
    before = copy.deepcopy(document)
    projected: Any
    if product == "splunk":
        count = splunk._index_total(document)
        projected = (
            None if count is None else (count, [(entry["name"], entry["content"]) for entry in document["entry"]])
        )
    else:
        valid = graylog._page_shape(document, array_key="entities", page=1, paginated_response=True)
        rows = graylog._page_entries(document, "entities")
        projected = (len(rows), rows) if valid else None
    assert document == before, "DTO validation must not mutate its input"
    return projected


@pytest.mark.parametrize("product", ["splunk", "graylog"])
@pytest.mark.parametrize("transform", ["reverse-fields", "escaped-pretty", "unknown-fields"])
def test_json_semantic_projection_is_invariant(product: str, transform: str) -> None:
    raw, source = _json_fixture(product)
    snapshot = copy.deepcopy(source)
    expected = _projection(product, raw)
    assert expected is not None
    variant = copy.deepcopy(source)
    if transform == "reverse-fields":
        variant = _reverse_fields(variant)
        changed = json.dumps(variant, ensure_ascii=False, separators=(",", ":")).encode()
    elif transform == "escaped-pretty":
        changed = (" \r\n" + json.dumps(variant, ensure_ascii=True, indent=3) + "\t\n").encode()
        assert b"\\u" in changed
    else:
        variant["fixture_ignored_metadata"] = {"order": [3, 1, 2], "label": "inert 雪", "optional": None}
        if product == "splunk":
            variant["paging"]["fixture_ignored"] = "opaque"
        else:
            variant["fixture_ignored_total"] = 99999
        changed = json.dumps(variant, ensure_ascii=False, indent=1).encode()
    assert changed != raw
    assert _projection(product, changed) == expected
    assert source == snapshot
    assert _projection(product, raw) == expected


@pytest.mark.parametrize("product", ["splunk", "graylog"])
@pytest.mark.parametrize("damage", ["missing-page-field", "boolean-page-field", "wrong-row-type"])
def test_json_invalid_neighbor_is_refused_without_contaminating_valid_source(product: str, damage: str) -> None:
    raw, source = _json_fixture(product)
    snapshot = copy.deepcopy(source)
    expected = _projection(product, raw)
    invalid = copy.deepcopy(source)
    if product == "splunk":
        if damage == "missing-page-field":
            del invalid["paging"]["offset"]
        elif damage == "boolean-page-field":
            invalid["paging"]["perPage"] = True
        else:
            invalid["entry"] = ["not-an-entry"]
    elif damage == "missing-page-field":
        del invalid["page"]
    elif damage == "boolean-page-field":
        invalid["page"] = True
    else:
        invalid["elements"] = ["not-an-entry"]
    invalid_before = copy.deepcopy(invalid)
    assert _projection(product, json.dumps(invalid).encode()) is None
    assert invalid == invalid_before
    assert source == snapshot
    assert _projection(product, raw) == expected


def _xml_projection(body):
    response = HttpResponse(status=200, headers={"Content-Type": "application/xml"}, body=body)
    root = em._parse_xml(response)
    count = em._count_from_query(root)
    if count is None:
        return None
    refs = root.find(em._TAG + "Refs")
    projection = (count, [{key: item.attrib[key] for key in ("Type", "UID", "Name")} for item in refs])
    assert response.body == body
    assert em._count_from_query(root) == count
    return projection


def _xml_variant(raw, transform):
    # Replace syntax positions only: the "e:" inside urn:fixture:1 is data.
    if transform == "default-numeric-escape":
        return (
            raw.replace(b"<e:", b"<")
            .replace(b"</e:", b"</")
            .replace(b"xmlns:e=", b"xmlns=")
            .replace("雪".encode(), b"&#x96EA;")
        )
    if transform == "prefix-whitespace":
        return (
            raw.replace(b"<e:", b"<dto:")
            .replace(b"</e:", b"</dto:")
            .replace(b"xmlns:e=", b"xmlns:dto=")
            .replace(b"><", b">\n  <")
        )
    return raw.replace(
        b'Type="BackupServerReference" UID="urn:fixture:1" Name="fixture ' + "雪".encode() + b'"',
        b'Name="fixture &#38634;" UID="urn:fixture:1" Type="BackupServerReference" FixtureIgnored="opaque"',
    ).replace(
        b'PageNum="1" PageSize="1" PagesCount="3"',
        b'PagesCount="3" PageSize="1" PageNum="1" FixtureIgnored="opaque"',
    )


@pytest.mark.parametrize("transform", ["default-numeric-escape", "prefix-whitespace", "attribute-order-unknown"])
def test_xml_wire_variants_preserve_count_and_exact_useful_reference_metadata(transform: str) -> None:
    raw = (_FIXTURES / "em-query.xml").read_bytes()
    expected = (3, [{"Type": "BackupServerReference", "UID": "urn:fixture:1", "Name": "fixture 雪"}])
    variant = _xml_variant(raw, transform)
    assert variant != raw
    assert b'UID="urn:fixture:1"' in variant
    assert _xml_projection(raw) == expected
    assert _xml_projection(variant) == expected
    assert _xml_projection(raw) == expected


@pytest.mark.parametrize("damage", ["wrong-namespace", "nonnumeric-count", "wrong-reference-type"])
def test_xml_structured_invalid_neighbor_does_not_change_valid_projection(damage: str) -> None:
    raw = (_FIXTURES / "em-query.xml").read_bytes()
    valid = _xml_variant(raw, "attribute-order-unknown")
    expected = _xml_projection(valid)
    assert expected is not None
    if damage == "wrong-namespace":
        invalid = valid.replace(b"http://www.veeam.com/ent/v1.0", b"urn:fixture:wrong")
    elif damage == "nonnumeric-count":
        invalid = valid.replace(b'PagesCount="3"', b'PagesCount="true"')
    else:
        invalid = valid.replace(b'Type="BackupServerReference"', b'Type="FixtureOtherReference"')
    assert invalid != valid
    assert _xml_projection(invalid) is None
    assert _xml_projection(valid) == expected
    assert _xml_projection(raw) == expected
