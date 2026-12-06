"""Programmatic fixed headers are access context, never anonymous auth proof.

No CLI --auth-header is added or assumed. Normal cli.py resets this context.
This pure fake-pool contract models the same merge as HttpSessionPool.
"""

from __future__ import annotations

import json
from urllib.parse import urlsplit

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.http_headers import custom_http_headers, merge_custom_http_headers
from redposture_core.stage_scan import _api_probe_once


class HeaderPool:
    def __init__(self, *, operational_status=200):
        self.operational_status = operational_status
        self.requests = []

    def request_once(self, method, url, *, headers=None, **kwargs):
        outgoing = merge_custom_http_headers(headers)
        self.requests.append((method, url, outgoing))
        path = urlsplit(url).path
        if path == "/api/":
            doc = {"dcim": "http://qa/api/dcim/", "ipam": "http://qa/api/ipam/", "status": "http://qa/api/status/"}
            return HttpResponse(200, json.dumps(doc).encode(), {"API-Version": "4.5"})
        if path == "/api/status/":
            return HttpResponse(200, b'{"netbox-version":"4.5.3"}', {})
        return HttpResponse(self.operational_status, b'{"count":0,"results":[]}', {})


@pytest.mark.parametrize("name", ["Authorization", "Cookie", "X-Api-Key", "Private-Token", "X-KSC-Session"])
@pytest.mark.parametrize("operational_status", [200, 403])
def test_fixed_auth_headers_preserve_identity_but_cannot_set_anonymous_required(name, operational_status):
    pool = HeaderPool(operational_status=operational_status)
    secret = "synthetic-context-value-not-for-output"
    with custom_http_headers([(name, secret)]):
        record = _api_probe_once("netbox", pool, "http://qa")
    assert record["status"] == "identified" and record["version"] == "4.5.3"
    assert record["auth_required"] is None
    assert record.get("auth_source") == "custom_headers"
    assert all(headers.get(name) == secret for _, _, headers in pool.requests)
    assert secret not in repr(record)


@pytest.mark.parametrize("custom", [None, [("X-Trace", "ordinary-context")]])
@pytest.mark.parametrize("operational_status", [200, 403])
def test_no_auth_header_keeps_the_existing_target_bound_anonymous_proof(custom, operational_status):
    with custom_http_headers(custom):
        record = _api_probe_once("netbox", HeaderPool(operational_status=operational_status), "http://qa")
    assert record["status"] == "identified"
    assert record["auth_required"] is (operational_status == 403)
    assert record.get("auth_source") != "custom_headers"


def _deep_metadata_response(monkeypatch):
    body = b'{"metadata":' + b"[" * 2000 + b"0" + b"]" * 2000 + b"}"
    original_loads = json.loads

    def depth_limited_loads(value, *args, **kwargs):
        # Exercise the actual failure deterministically even if an unrelated
        # interpreter/test has raised the process recursion limit.
        if value == body or value == body.decode():
            raise RecursionError("controlled excessive metadata nesting")
        return original_loads(value, *args, **kwargs)

    monkeypatch.setattr(json, "loads", depth_limited_loads)
    return HttpResponse(200, body, {})


def test_identity_diagnostic_parser_never_escapes_on_deep_json(monkeypatch):
    from types import SimpleNamespace

    from redposture_core.stage_scan import _IdentityHTTP

    response = _deep_metadata_response(monkeypatch)
    pool = SimpleNamespace(request_once=lambda *args, **kwargs: response)
    identity = _IdentityHTTP(pool)
    observed = identity.request_once("GET", "http://qa/api/status/")
    assert observed is response and observed.body == response.body
    assert identity.requests == 1 and identity.diagnostics.attempts == 1
    assert not observed.error and not observed.truncated


def test_confirmed_netbox_root_is_not_lost_when_later_metadata_is_deep_json(monkeypatch):
    from redposture_core.stage_scan import _IdentityHTTP

    response = _deep_metadata_response(monkeypatch)

    class DeepStatusPool(HeaderPool):
        def request_once(self, method, url, *, headers=None, **kwargs):
            if urlsplit(url).path == "/api/status/":
                self.requests.append((method, url, merge_custom_http_headers(headers)))
                return response
            return super().request_once(method, url, headers=headers, **kwargs)

    pool = DeepStatusPool()
    with custom_http_headers(None):
        record = _api_probe_once("netbox", _IdentityHTTP(pool), "http://qa")
    assert record["status"] == "identified" and record["product"] == "netbox"
    assert record["version"] is None
    assert record["auth_required"] is False, "a separate actual operational count still succeeds anonymously"
    assert len(pool.requests) == 5
