"""A complete public StatusView can identify NetBox without proving data access."""

from __future__ import annotations

import json
from urllib.parse import urlsplit

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.inventory_adapters import netbox


def status_document():
    return {
        "netbox-version": "4.5.3",
        "netbox-full-version": "4.5.3",
        "django-version": "5.2.8",
        "python-version": "3.12.12",
        "hostname": "qa-node",
        "installed_apps": {"django": "5.2.8"},
        "plugins": {},
        "rq-workers-running": 1,
    }


class Pool:
    def __init__(self, gate=401, document=None, *, status_headers=None, flags=None):
        self.gate = gate
        self.document = document if document is not None else status_document()
        self.status_headers = status_headers or {}
        self.flags = flags or {}
        self.calls = []

    def request_once(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        path = urlsplit(url).path.removeprefix("/mounted")
        if path == "/api/status/":
            return HttpResponse(200, json.dumps(self.document).encode(), self.status_headers, **self.flags)
        return HttpResponse(self.gate, b'{"detail":"Access denied"}', {})


@pytest.mark.parametrize("gate", [401, 403, 404])
@pytest.mark.parametrize("headers", [{}, {"API-Version": "4.5"}])
def test_full_public_status_identifies_product_but_never_invents_operational_access(gate, headers):
    pool = Pool(gate, status_headers=headers)
    record = netbox.inspect("https://host.invalid/mounted", pool, token=None)
    assert record["status"] == "identified" and record["product_version"] == "4.5.3"
    assert record["auth_required"] is (True if gate in (401, 403) else None)
    assert record["auth"]["status"] == "anonymous"
    assert record["inventory"] == {"api_version": "4.5"}
    assert record["sources"]["netbox_api"] == ("denied" if gate != 404 else "unknown")
    assert record["sources"]["netbox_status"] == "allowed"
    assert len([1 for _, url, _ in pool.calls if urlsplit(url).path.endswith("/status/")]) == 1
    assert all(method == "GET" and urlsplit(url).path.startswith("/mounted/") for method, url, _ in pool.calls)
    assert not any("Authorization" in kwargs["headers"] for _, _, kwargs in pool.calls)


@pytest.mark.parametrize("key", tuple(key for key in status_document() if key != "netbox-full-version"))
def test_missing_or_untyped_status_fields_do_not_bypass_the_strict_root_proof(key):
    doc = status_document()
    del doc[key]
    record = netbox.inspect("http://host.invalid", Pool(document=doc), token=None)
    assert record["status"] == "unverified" and record["auth_required"] is None


@pytest.mark.parametrize(
    "replacement",
    [
        {"netbox-version": "unknown"},
        {"django-version": "unknown"},
        {"python-version": "unknown"},
        {"plugins": []},
        {"installed_apps": []},
        {"rq-workers-running": True},
        {"rq-workers-running": -1},
        {"hostname": None},
    ],
)
def test_wrong_status_types_stay_unverified(replacement):
    record = netbox.inspect("http://host.invalid", Pool(document={**status_document(), **replacement}), token=None)
    assert record["status"] == "unverified"


@pytest.mark.parametrize("flags", [{"truncated": True}, {"error": "EOF"}, {"redirect_history": ("http://elsewhere",)}])
def test_incomplete_or_redirected_status_cannot_identify(flags):
    record = netbox.inspect("http://host.invalid", Pool(flags=flags), token=None)
    assert record["status"] == "unverified"


def test_mismatching_api_release_header_is_not_a_netbox_proof():
    record = netbox.inspect("http://host.invalid", Pool(status_headers={"API-Version": "3.7"}), token=None)
    assert record["status"] == "unverified"


@pytest.mark.parametrize("credentials", [{"token": "abc"}, {"token": None, "username": "qa", "password": "pw"}])
def test_public_status_cannot_accept_credentials(credentials):
    pool = Pool()
    record = netbox.inspect("http://host.invalid", pool, **credentials)
    assert record["status"] == "unverified" and record["auth"]["status"] == "unknown"
    assert not any(urlsplit(url).path.endswith("/status/") for _, url, _ in pool.calls)
