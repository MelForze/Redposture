"""SOAP streaming preserves closed property values, namespaces and ownership."""

from __future__ import annotations

import json
import time
from types import SimpleNamespace

import pytest

from redposture_core import vmware_xml
from redposture_core.clients.http_api import HttpResponse
from redposture_core.data_discovery import inspect_record
from redposture_core.discovery_mapping import DiskObjectStore
from redposture_core.discovery_options import UNLIMITED_DISCOVER_BYTES
from redposture_core.discovery_values import DiskBackedText, iter_json_chunks
from redposture_core.vmware_xml import first, read_soap_document


class Pool:
    def __init__(self, payload):
        self.payload = payload

    def request_stream(self, method, url, **options):
        options["on_response"](200, {})
        try:
            for offset in range(0, len(self.payload), 8191):
                options["on_chunk"](self.payload[offset : offset + 8191])
        except Exception as exc:
            return HttpResponse(200, b"", {}, error=type(exc).__name__, truncated=True)
        return HttpResponse(200, b"", {})


def envelope(inner: bytes) -> bytes:
    return (
        b'<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">'
        b'<s:Body><RetrievePropertiesExResponse xmlns="urn:vim25"><returnval>'
        + inner
        + b"</returnval></RetrievePropertiesExResponse></s:Body></s:Envelope>"
    )


def read(payload, *, deadline=None):
    return read_soap_document(
        Pool(payload),
        "https://fixture/sdk",
        method="RetrievePropertiesEx",
        body=b"request",
        headers={"Cookie": "owned-session"},
        timeout=1,
        deadline=deadline,
    )


def test_large_soap_values_exact_and_option_pair_keeps_field_meaning():
    secret = "fixture-" + "пароль😀" * 20_000
    result = read(
        envelope(
            b"<objects><propSet><name>config.extraConfig</name><val><OptionValue>"
            b"<key>guestinfo.password</key><value>"
            + secret.encode()
            + b"</value></OptionValue></val></propSet></objects>"
        )
    )
    assert result.complete and result.error is None
    obj = first(result.value, "objects")
    option = first(first(first(obj, "propSet"), "val"), "OptionValue")
    assert isinstance(option["guestinfo.password"], DiskBackedText)
    materialized = json.loads("".join(iter_json_chunks(option)))
    assert materialized == {"guestinfo.password": secret}


def test_failed_xml_keeps_complete_objects_but_discards_interrupted_value():
    complete = b"<objects><propSet><name>password</name><val>complete-fixture-secret</val></propSet></objects>"
    payload = envelope(complete + b"<objects><propSet><name>password</name><val>prefix")
    result = read(payload[: payload.index(b"</returnval>")])
    assert not result.complete
    output = "".join(iter_json_chunks(result.value))
    assert "complete-fixture-secret" in output and "prefix" not in output


@pytest.mark.parametrize(
    "payload",
    [
        b'<!DOCTYPE s [<!ENTITY x "secret">]>' + envelope(b"<objects>&x;</objects>"),
        b'<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault/></s:Body></s:Envelope>',
        envelope(b'<objects xmlns="urn:other">not-a-property</objects>'),
        envelope(b"").replace(b"</s:Envelope>", b"<s:Body/></s:Envelope>"),
        envelope(b"").replace(b"</s:Body>", b'<RetrievePropertiesExResponse xmlns="urn:vim25"/></s:Body>'),
    ],
)
def test_unsafe_ambiguous_or_fault_documents_never_confirm_complete(payload):
    assert not read(payload).complete


def test_deadline_excludes_open_candidates():
    result = read(envelope(b"<objects>secret</objects>"), deadline=time.monotonic() - 1)
    assert not result.complete and result.error == "time_budget"


def test_option_names_are_context_not_additional_secret_values():
    result = read(
        envelope(
            b"<objects><val><OptionValue><key>start_password</key>"
            b"<value>fixture-source-password-12ab</value></OptionValue></val></objects>"
        )
    )
    assert result.complete
    discovery = inspect_record(
        "vmware",
        {"vmware_metadata": {"/sdk/properties": result.value}},
        max_seconds=10,
        max_bytes=UNLIMITED_DISCOVER_BYTES,
    )
    assert {finding["value"] for finding in discovery["findings"]} == {"fixture-source-password-12ab"}


def test_xml_deadline_recovery_returns_closed_values(monkeypatch):
    clock = [0.0]
    monkeypatch.setattr(vmware_xml, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    prefix = envelope(b"<objects><val>password=fixture-closed-secret-91ab</val></objects>")
    prefix = prefix[: prefix.index(b"</returnval>")]

    class DeadlinePool:
        def request_stream(self, method, url, **options):
            options["on_response"](200, {})
            options["on_chunk"](prefix)
            clock[0] = 2.0
            return HttpResponse(200, b"", {}, error="timeout", truncated=True)

    result = read_soap_document(
        DeadlinePool(),
        "https://fixture/sdk",
        method="RetrievePropertiesEx",
        body=b"request",
        headers={},
        timeout=1,
        deadline=1.0,
    )
    assert not result.complete and result.error == "time_budget"
    assert "fixture-closed-secret-91ab" in "".join(iter_json_chunks(result.value))


def test_duplicate_property_returnval_is_incomplete_not_first_wins():
    payload = envelope(b"<objects>first</objects>").replace(
        b"</RetrievePropertiesExResponse>",
        b"<returnval><objects>second</objects></returnval></RetrievePropertiesExResponse>",
    )
    result = read(payload)
    assert not result.complete and result.error == "ambiguous_property_result"
    recovered = "".join(iter_json_chunks(result.value))
    assert "first" in recovered and "second" in recovered


def test_open_option_label_is_not_a_closed_secret():
    payload = envelope(
        b"<objects><val><OptionValue><key>good_password</key><value>fixture-closed-password-12ab</value>"
        b"</OptionValue><OptionValue><key>db_password</key><value>unfinished"
    )
    payload = payload[: payload.index(b"</returnval>")]
    result = read(payload)
    assert not result.complete
    discovery = inspect_record(
        "vmware",
        {"vmware_metadata": {"/sdk/properties": result.value}},
        max_seconds=10,
        max_bytes=UNLIMITED_DISCOVER_BYTES,
    )
    assert {finding["value"] for finding in discovery["findings"]} == {"fixture-closed-password-12ab"}


def test_xml_persistent_attachment_failure_keeps_just_closed_value(monkeypatch):
    original = DiskObjectStore.put
    failed = False

    def put(self, identifier, key, value, **options):
        nonlocal failed
        if options.get("array") and value == "fixture-new-secret-91ab":
            failed = True
        if failed:
            raise OSError("persistent attachment failure")
        return original(self, identifier, key, value, **options)

    monkeypatch.setattr(DiskObjectStore, "put", put)
    payload = envelope(
        b"<objects><val><OptionValue><key>old_password</key><value>fixture-old-secret-91ab</value>"
        b"</OptionValue><OptionValue><key>new_password</key><value>fixture-new-secret-91ab</value>"
        b"</OptionValue></val></objects>"
    )
    result = read(payload)
    assert not result.complete
    text = "".join(iter_json_chunks(result.value))
    assert "fixture-old-secret-91ab" in text and "fixture-new-secret-91ab" in text
