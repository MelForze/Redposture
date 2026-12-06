"""A blocked cluster catalogue is distinct from public typed node identity."""

from __future__ import annotations

import json
from urllib.parse import urlsplit

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.inventory_adapters import graylog


def system_document():
    return {
        "facility": "graylog-server",
        "node_id": "a86837f9-1357-4e31-b53a-7aa4a8698a77",
        "cluster_id": "ed3798e0-87ac-491d-bc45-4fdc32db748e",
        "version": "7.2.2+qa",
    }


class Pool:
    def __init__(self, gate=401, document=None, *, hello=None, status=200, **flags):
        self.gate = gate
        self.hello = hello
        self.document = document if document is not None else system_document()
        self.status = status
        self.flags = flags
        self.calls = []

    def request_once(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        path = urlsplit(url).path.removeprefix("/mounted")
        if path == "/api/cluster":
            return HttpResponse(self.gate, b'{"message":"Access denied"}', {})
        if path == "/api/" and self.hello is not None:
            return HttpResponse(self.status, json.dumps(self.hello).encode(), {}, **self.flags)
        if path == "/api/system":
            return HttpResponse(self.status, json.dumps(self.document).encode(), {}, **self.flags)
        return HttpResponse(404, b"{}", {})


@pytest.mark.parametrize("gate", [401, 403, 404])
def test_anonymous_cluster_gate_can_use_independent_typed_local_identity(gate):
    pool = Pool(gate)
    record = graylog.inspect("https://host.invalid/mounted", pool, token=None)
    assert record["status"] == "identified"
    assert record["product"] == "graylog" and record["product_version"] == "7.2.2+qa"
    assert record["auth_required"] is (True if gate in (401, 403) else None)
    assert record["auth"]["status"] == "anonymous"
    assert record["inventory"] == {}, "local node identity does not prove a cluster count"
    assert record["sources"]["system"] == "allowed"
    assert all(method == "GET" and urlsplit(url).path.startswith("/mounted/") for method, url, _ in pool.calls)
    assert len(pool.calls) == 3
    assert "a86837f9" not in repr(record) and "ed3798e0" not in repr(record)


@pytest.mark.parametrize(
    "document",
    [
        {"version": "7.2.2+qa"},
        {"facility": "other-server", "node_id": "node", "cluster_id": "cluster", "version": "7.2.2"},
        {"facility": "graylog-server", "node_id": [], "cluster_id": "cluster", "version": "7.2.2"},
        {"facility": "graylog-server", "node_id": "node", "cluster_id": "cluster", "version": "bad"},
    ],
)
def test_generic_or_malformed_public_system_does_not_confirm_identity(document):
    record = graylog.inspect("http://host.invalid", Pool(document=document), token=None)
    assert record["status"] == "unverified" and record["product"] is None
    assert record["auth_required"] is None


@pytest.mark.parametrize(
    "flags", [{"truncated": True}, {"error": "unexpected EOF"}, {"redirect_history": ("http://other.invalid",)}]
)
def test_incomplete_or_redirected_system_is_never_identity(flags):
    record = graylog.inspect("http://host.invalid", Pool(**flags), token=None)
    assert record["status"] == "unverified" and record["product"] is None


@pytest.mark.parametrize(
    "credentials", [{"token": "supplied-token"}, {"token": None, "username": "reader", "password": "pw"}]
)
def test_public_status_fallback_does_not_verify_supplied_credentials(credentials):
    pool = Pool()
    record = graylog.inspect("https://host.invalid", pool, **credentials)
    assert record["status"] == "unverified"
    assert record["auth"]["status"] == "unknown"
    assert len(pool.calls) == 1, "credential denial does not trigger an anonymous metadata bypass"


def hello_document():
    doc = system_document()
    del doc["facility"]
    doc["tagline"] = "Manage your logs in the dark and have lasers going and make it look like you're from space!"
    return doc


@pytest.mark.parametrize("gate", [401, 403, 404])
def test_documented_public_hello_does_not_need_protected_system_route(gate):
    pool = Pool(gate, hello=hello_document())
    record = graylog.inspect("https://host.invalid/mounted", pool, token=None)
    assert record["status"] == "identified" and record["product_version"] == "7.2.2+qa"
    assert record["auth_required"] is (True if gate in (401, 403) else None)
    assert record["auth"]["status"] == "anonymous" and record["inventory"] == {}
    assert record["sources"]["public_identity"] == "allowed"
    assert len(pool.calls) == 2


@pytest.mark.parametrize("field", ["tagline", "node_id", "cluster_id", "version"])
def test_public_hello_requires_all_independent_typed_fields(field):
    doc = hello_document()
    doc[field] = "unknown"
    pool = Pool(hello=doc, document={})
    record = graylog.inspect("http://host.invalid", pool, token=None)
    assert record["status"] == "unverified" and record["auth_required"] is None
