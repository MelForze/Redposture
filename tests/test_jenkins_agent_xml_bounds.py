"""Jenkins XML values, attributes, topology and identity stay bounded and exact."""

from __future__ import annotations

import hashlib
import os
from types import SimpleNamespace
from xml.parsers import expat

import pytest

from redposture_core.discovery_values import DiskBackedText
from redposture_core.modules.jenkins.discover_agents import AgentXML
from redposture_core.storage_discovery import DiscoveryCollector

NAME = "qa-agent"
SOURCE = "/computer/qa-agent/config.xml"
ENV = "/slave/nodeProperties/hudson.slaves.EnvironmentVariablesNodeProperty/envVars/tree-map/env"
SECRET = "qa-closed-config!42"


def make(name=NAME):
    ctx = SimpleNamespace(host="qa.invalid", port=8080, args=SimpleNamespace(discover_time=600))
    collector = DiscoveryCollector("jenkins", ctx, {"is_jenkins": True, "status": "valid_credentials"})
    return AgentXML(name, collector, SOURCE), collector


def text(value):
    return "".join(value.iter_text_chunks()) if isinstance(value, DiskBackedText) else value


def contents(collector):
    return [text(finding["value"]) for finding in collector.result()["findings"]]


def feed_all(reader, body, size):
    for start in range(0, len(body), size):
        reader.feed(body[start : start + size])


@pytest.mark.parametrize("chunk", [1, 2, 7, 65_536])
def test_complete_attribute_has_exact_value_and_attribute_place(chunk):
    reader, collector = make()
    try:
        feed_all(reader, b'<slave><name>qa-agent</name><launcher password="qa-attribute-only!42"/></slave>', chunk)
        reader.finish()
    finally:
        reader.close()
    report = collector.result()
    assert contents(collector) == ["qa-attribute-only!42"]
    assert str(report["findings"][0]["object_path"]) == "$./computer/qa-agent/config.xml/slave/launcher/@password"


def test_neutral_attribute_name_cannot_hide_a_complete_uri_credential():
    reader, collector = make()
    try:
        reader.feed(
            b'<slave><name>qa-agent</name><launcher connection="postgres://qa:attr-uri!42@db.invalid/qa"/></slave>'
        )
        reader.finish()
    finally:
        reader.close()
    assert contents(collector) == ["postgres://qa:attr-uri!42@db.invalid/qa"]


@pytest.mark.parametrize("name", ["other-agent", "qa-agent"])
def test_root_attribute_waits_for_exact_closed_node_name_gate(name):
    reader, collector = make()
    try:
        reader.feed(b'<slave password="qa-pending-identity!42">')
        assert not collector.result()["findings"]
        if name != NAME:
            with pytest.raises(ValueError, match="name"):
                reader.feed(("<name>" + name + "</name>").encode())
            assert not collector.result()["findings"]
        else:
            reader.feed(b"<name>qa-agent</name></slave>")
            reader.finish()
            assert contents(collector) == ["qa-pending-identity!42"]
    finally:
        reader.close()


@pytest.mark.parametrize("root", [b"html", b"error", b"login", b"exception"])
def test_invalid_root_is_rejected_before_its_unbounded_attribute_body(root):
    reader, collector = make()
    try:
        # No closing '>' or quote is supplied. Do not let a downstream XML
        # parser accumulate this header before discovering its invalid root.
        with pytest.raises(ValueError, match="root"):
            reader.feed(b"<" + root + b' password="')
        assert not collector.result()["findings"]
    finally:
        reader.close()


@pytest.mark.parametrize("chunk", [1, 3, 17])
def test_utf8_entity_cdata_and_env_pair_semantics_stay_exact(chunk):
    reader, collector = make("qa-агент")
    body = (
        '<slave><name>qa-агент</name><!-- password="comment-only!42" -->'
        "<nodeProperties><hudson.slaves.EnvironmentVariablesNodeProperty><envVars><tree-map><int>2</int>"
        "<string>DB_PASSWORD</string><string>qa&amp;ä&#x1F600;!42</string>"
        "<string>OTHER_PASSWORD</string><string><![CDATA[qa&lt;literal>!42]]></string>"
        "</tree-map></envVars></hudson.slaves.EnvironmentVariablesNodeProperty></nodeProperties></slave>"
    ).encode()
    try:
        feed_all(reader, body, chunk)
        reader.finish()
    finally:
        reader.close()
    assert set(contents(collector)) == {"qa&ä😀!42", "qa&lt;literal>!42"}
    places = {str(finding["object_path"]) for finding in collector.result()["findings"]}
    assert places == {"$." + SOURCE + ENV + ".DB_PASSWORD", "$." + SOURCE + ENV + ".OTHER_PASSWORD"}


@pytest.mark.parametrize(
    "body",
    [
        b'<!DOCTYPE slave [<!ENTITY x "secret">]><slave><name>qa-agent</name>&x;</slave>',
        b'<slave><name>qa-agent</name><launcher password="qa&unknown;!42"/></slave>',
        b'<slave><name>qa-agent</name><launcher password="qa&#0;!42"/></slave>',
        b'<slave><name>qa-agent</name><launcher password="qa<invalid!42"/></slave>',
        b"<slave><name>qa-agent</name><!-- invalid -- middle --></slave>",
    ],
)
def test_invalid_xml_and_entity_expansion_never_claim_a_valid_source(body):
    reader, collector = make()
    try:
        with pytest.raises((ValueError, expat.ExpatError)):
            # Accept the current expat error type and a future strict lexer's
            # ValueError; the source adapter must convert either to partial.
            reader.feed(body)
            reader.finish()
    finally:
        reader.close()


def test_closed_values_survive_later_invalid_utf8_or_incomplete_attribute():
    for tail in (b'<launcher password="unfinished', b"\xff"):
        reader, collector = make()
        try:
            try:
                reader.feed(b"<slave><name>qa-agent</name><password>qa-closed-config!42</password>" + tail)
                reader.finish()
            except (ValueError, expat.ExpatError):
                pass
        finally:
            reader.close()
        assert contents(collector) == [SECRET]


@pytest.mark.parametrize("value", [b"qa\nraw\tline!42", b"qa&#10;literal&#9;line!42"])
def test_xml_attribute_whitespace_and_character_reference_normalization(value):
    reader, collector = make()
    try:
        reader.feed(b'<slave><name>qa-agent</name><launcher password="' + value + b'"/></slave>')
        reader.finish()
    finally:
        reader.close()
    expected = "qa raw line!42" if b"&#" not in value else "qa\nliteral\tline!42"
    assert contents(collector) == [expected]


@pytest.mark.parametrize(
    "body",
    [
        b'<slave><name>qa-agent</name><launcher password="first!42"password="second!42"/></slave>',
        b'<slave><name>qa-agent</name><launcher password="first!42" password="second!42"/></slave>',
        b"<slave><name>qa-agent</name><launcher a=unquoted/></slave>",
        b"<slave><name>qa-agent</name><launcher></other></slave>",
        b"<slave><name>qa-agent</name></slave><slave/>",
        b"<slave><name>qa-agent</name><launcher / ></slave>",
        b"<slave><name>qa-agent</name>]]></slave>",
        b'<?xml version="1.&#48;"?><slave><name>qa-agent</name></slave>',
        b'<?xml encoding="UTF-8" version="1.0"?><slave><name>qa-agent</name></slave>',
        b' <?xml version="1.0"?><slave><name>qa-agent</name></slave>',
    ],
)
def test_full_xml_syntax_is_validated_without_passing_large_tokens_to_expat(body):
    reader, _collector = make()
    try:
        with pytest.raises(ValueError):
            feed_all(reader, body, 3)
            reader.finish()
    finally:
        reader.close()


@pytest.mark.parametrize("chunk", [1, 2, 65_536])
def test_xml_declaration_bom_crlf_and_comments_preserve_existing_values(chunk):
    reader, collector = make()
    body = (
        b'\xef\xbb\xbf<?xml version="1.1" encoding="UTF-8" standalone="yes"?>\r\n'
        b"<slave><name>qa-agent</name><!-- ordinary comment -->"
        b"<password>qa\r\nline\rnormalized!42</password></slave>\r\n"
    )
    try:
        feed_all(reader, body, chunk)
        reader.finish()
    finally:
        reader.close()
    assert contents(collector) == ["qa\nline\nnormalized!42"]


def test_many_attributes_and_long_names_use_disk_backed_identity_and_places():
    reader, collector = make()
    long_name = "field" + "q" * 70_000
    try:
        reader.feed(b"<slave><name>qa-agent</name><launcher ")
        for index in range(1000):
            reader.feed(f'a{index}="ordinary" '.encode())
        reader.feed(long_name.encode() + b'="postgres://qa:long-name!42@db.invalid/qa"/></slave>')
        reader.finish()
    finally:
        reader.close()
    findings = collector.result()["findings"]
    assert len(findings) == 1
    assert text(findings[0]["value"]) == "postgres://qa:long-name!42@db.invalid/qa"
    assert text(findings[0]["object_path"]) == "$./computer/qa-agent/config.xml/slave/launcher/@" + long_name


def test_completed_attribute_survives_an_unfinished_later_attribute_without_prefix():
    reader, collector = make()
    try:
        reader.feed(b'<slave><name>qa-agent</name><launcher password="qa-closed-attribute!42" other="unfinished')
        with pytest.raises(ValueError):
            reader.finish()
    finally:
        reader.close()
    assert contents(collector) == ["qa-closed-attribute!42"]


@pytest.mark.skipif(
    os.environ.get("JENKINS_XML_TOKEN_MODELS") != "1", reason="root's sequential large-token lease only"
)
@pytest.mark.parametrize("size", [10_000_000, 100_000_000])
def test_large_attribute_preserves_full_value_and_place_without_eager_generator(size):
    reader, collector = make()
    head, tail = b"postgres://qa:", b"@db.invalid/qa"
    digest = hashlib.sha256()
    try:
        reader.feed(b'<slave><name>qa-agent</name><launcher connection="')
        digest.update(head)
        reader.feed(head)
        remaining = size - len(head) - len(tail)
        block = b"q" * 65_536
        while remaining:
            part = block[: min(len(block), remaining)]
            digest.update(part)
            reader.feed(part)
            remaining -= len(part)
        digest.update(tail)
        reader.feed(tail + b'"/></slave>')
        reader.finish()
    finally:
        reader.close()
    findings = collector.result()["findings"]
    assert len(findings) == 1 and isinstance(findings[0]["value"], DiskBackedText)
    assert findings[0]["value"].byte_length == size and findings[0]["value"].digest == digest.hexdigest()
    assert str(findings[0]["object_path"]) == "$./computer/qa-agent/config.xml/slave/launcher/@connection"
