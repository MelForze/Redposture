"""Strict new global-config reader contracts; run under the PVE QA lease."""

from __future__ import annotations

import gzip
import hashlib
import json
import time

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.discovery_values import DiskBackedText
from redposture_core.modules.proxmox.discovery import stream_proxmox_config_response


class ConfigPool:
    def __init__(self, body, *, encoding="", tail=None):
        self.body = body
        self.encoding = encoding
        self.tail = tail

    def request_stream(self, method, url, *, on_response, on_chunk, **kwargs):
        assert method == "GET"
        assert kwargs["allow_cross_origin_redirects"] is False
        assert kwargs["follow_redirects_enabled"] is False
        assert kwargs["stream_response_body"] is True
        headers = {"Content-Encoding": self.encoding} if self.encoding else {}
        on_response(200, headers)
        for offset in range(0, len(self.body), 113):
            on_chunk(self.body[offset : offset + 113])
        if self.tail:
            self.tail(on_chunk)
        return HttpResponse(200, b"", headers)


def read(body, endpoint="/storage", **kwargs):
    pool = ConfigPool(body, encoding=kwargs.pop("encoding", ""), tail=kwargs.pop("tail", None))
    return stream_proxmox_config_response(
        pool,
        "https://qa.invalid/mount/api2/json" + endpoint,
        endpoint,
        headers={"Authorization": "PVEAPIToken=reader@pve!own=fixture"},
        timeout=1,
        deadline=time.monotonic() + 30,
        **kwargs,
    )


@pytest.mark.parametrize("suffix", [b"", b',"storage":"ambiguous"', b',"type":"dir"'])
def test_closed_row_identity_and_type_are_unique_before_commit(suffix):
    body = b'{"data":[{"password":"qa-valid-secret-value","type":"pbs","storage":"own"' + suffix + b"}]}"
    _status, payload, headers, _error = read(body)
    assert bool(payload.findings) is (not suffix)
    assert payload.completed is (not suffix)
    assert bool(headers.get("x-redposture-discovery-error")) is bool(suffix)


def test_duplicate_catalogue_identity_keeps_first_and_never_enqueues_second():
    body = b'{"data":[{"realm":"own","type":"openid","password":"first-returned-value"},{"realm":"own","type":"openid","password":"ambiguous-second-value"}]}'
    _status, payload, _headers, _error = read(body, "/access/domains")
    assert list(payload.ids("realm")) == ["own"]
    assert {item["sample"] for item in payload.findings} == {"first-returned-value"}
    assert not payload.completed


@pytest.mark.parametrize(
    "body",
    [
        b'[{"storage":"own","type":"pbs","password":"not-a-config-envelope"}]',
        b'{"errors":{},"data":[{"storage":"own","type":"pbs","password":"not-a-config-envelope"}]}',
        b'{"data":{"storage":"own","type":"pbs","password":"not-a-config-envelope"}}',
    ],
)
def test_wrong_and_error_envelopes_publish_no_candidates(body):
    _status, payload, _headers, _error = read(body)
    assert not payload.completed and not payload.findings


@pytest.mark.parametrize("realm", ["different", True, 42])
def test_detail_returned_identity_must_match_requested_realm(realm):
    body = json.dumps({"data": {"realm": realm, "type": "openid", "password": "mismatched-secret-value"}}).encode()
    _status, payload, _headers, _error = read(body, "/access/domains/own")
    assert not payload.findings and not payload.completed


def test_gzip_full_large_value_and_physical_place_survive_without_body_join():
    value = "prefix-" + "Ab7λ" * 20_000 + "-tail"
    body = json.dumps({"data": [{"password": value, "type": "pbs", "storage": "own"}]}).encode()
    _status, payload, headers, _error = read(gzip.compress(body), encoding="gzip")
    assert payload.completed and "x-redposture-discovery-error" not in headers
    finding = next(item for item in payload.findings if isinstance(item["sample"], DiskBackedText))
    assert finding["sample"].digest == hashlib.sha256(value.encode()).hexdigest()
    assert finding["path"] == "$[0].password" and finding["endpoint"] == "/storage"


@pytest.mark.parametrize("encoding", ["br", "gzip, identity"])
def test_unsupported_encoding_is_incomplete_without_scanning(encoding):
    _status, payload, _headers, _error = read(
        b'{"data":[{"storage":"own","type":"pbs","password":"not-decoded-secret"}]}', encoding=encoding
    )
    assert not payload.completed and not payload.findings
    assert payload.diagnostics["unsupported_content_encoding"] == 1


def test_incomplete_gzip_trailer_retains_only_closed_prefix():
    body = b'{"data":[{"storage":"own","type":"pbs","password":"returned-closed-prefix"}]}'
    _status, payload, _headers, _error = read(gzip.compress(body)[:-5], encoding="gzip")
    assert not payload.completed
    assert any(item["sample"] == "returned-closed-prefix" for item in payload.findings)


def test_cancel_between_rows_exposes_typed_halt_and_withholds_open_row():
    state = {"cancelled": False}

    def tail(on_chunk):
        state["cancelled"] = True
        on_chunk(b'{"password":"open-cancel-candidate"')

    _status, payload, _headers, _error = read(
        b'{"data":[{"storage":"own","type":"pbs","password":"closed-cancel-prefix"},',
        tail=tail,
        cancelled=lambda: state["cancelled"],
    )
    assert payload.cancelled and payload.halted and not payload.completed
    assert {item["sample"] for item in payload.findings} == {"closed-cancel-prefix"}


def test_cancel_during_closed_row_disk_replay_keeps_prior_acknowledged_field():
    state = {"cancelled": False}
    emitted = []

    def finding(item):
        emitted.append(item)
        state["cancelled"] = True

    body = b'{"data":[{"storage":"own","type":"pbs","api_token":"closed-replay-first-token","other_token":"closed-replay-later-token"}]}'
    _status, payload, _headers, _error = read(body, on_finding=finding, cancelled=lambda: state["cancelled"])
    assert payload.cancelled and payload.halted and not payload.deadline_exceeded
    assert not payload.completed and len(emitted) == 1
    assert {item["sample"] for item in payload.findings} == {"closed-replay-first-token"}


def test_invalid_utf8_after_closed_row_keeps_only_valid_prefix():
    body = b'{"data":[{"storage":"own","type":"pbs","password":"closed-unicode-prefix"},\xff'
    _status, payload, _headers, _error = read(body)
    assert not payload.completed
    assert {item["sample"] for item in payload.findings} == {"closed-unicode-prefix"}


def test_disk_event_failure_after_closed_row_preserves_first_row(monkeypatch):
    from redposture_core.modules.proxmox.config_reader import _ConfigReader

    original = _ConfigReader.event

    def event(self, kind, path, value):
        if self.row == ("data", 1):
            raise OSError("owned event spool fault")
        original(self, kind, path, value)

    monkeypatch.setattr(_ConfigReader, "event", event)
    body = b'{"data":[{"storage":"own","type":"pbs","password":"closed-disk-prefix"},{"storage":"next","type":"pbs","password":"disk-uncommitted-value"}]}'
    _status, payload, _headers, _error = read(body)
    assert not payload.completed and payload.diagnostics["storage_failure"] == 1
    assert {item["sample"] for item in payload.findings} == {"closed-disk-prefix"}


def test_returned_oidc_client_key_uses_original_carrier_and_physical_place():
    body = b'{"data":{"type":"openid","client-key":"qa-returned-client-secret"}}'
    _status, payload, _headers, _error = read(body, "/access/domains/own")
    assert payload.completed
    assert any(
        item["sample"] == "qa-returned-client-secret"
        and item["endpoint"] == "/access/domains/own"
        and item["path"] == "$.client-key"
        for item in payload.findings
    )


@pytest.mark.parametrize("marker", ["********", "[redacted]", "<redacted>"])
def test_server_client_key_masks_remain_unrecovered(marker):
    body = json.dumps({"data": {"type": "openid", "client-key": marker}}).encode()
    _status, payload, _headers, _error = read(body, "/access/domains/own")
    assert payload.completed and not payload.findings


@pytest.mark.parametrize("identity", ["a", "1wrong", "bad/path", "bad_", "bad "])
def test_storage_identity_uses_official_parse_id_format(identity):
    body = json.dumps(
        {"data": [{"storage": identity, "type": "pbs", "password": "invalid-id-hidden-candidate"}]}
    ).encode()
    _status, payload, _headers, _error = read(body)
    assert not payload.completed and not payload.findings


@pytest.mark.parametrize("identity", ["a", "1wrong", "bad/path", "r" * 33])
def test_realm_navigation_uses_official_regex_and_max_length32(identity):
    body = json.dumps(
        {"data": [{"realm": identity, "type": "openid", "password": "invalid-realm-hidden-candidate"}]}
    ).encode()
    _status, payload, _headers, _error = read(body, "/access/domains")
    assert not payload.completed and not payload.findings and not payload.ids("realm")


def test_official_realm_boundary32_is_queued_without_truncation():
    realm = "r" * 32
    _status, payload, _headers, _error = read(
        json.dumps({"data": [{"realm": realm, "type": "openid"}]}).encode(), "/access/domains"
    )
    assert payload.completed and list(payload.ids("realm")) == [realm]


@pytest.mark.parametrize("field", ["storage", "type"])
def test_no_invented_size_cutoff_for_storage_identity_or_plugin_type(field):
    row = {"storage": "own", "type": "pbs", "password": "large-metadata-row-secret"}
    row[field] = "a" * 90_000
    _status, payload, headers, _error = read(json.dumps({"data": [row]}).encode())
    assert payload.completed and "x-redposture-discovery-error" not in headers
    assert {item["sample"] for item in payload.findings} == {"large-metadata-row-secret"}
