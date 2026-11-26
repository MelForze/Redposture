"""Versioned XML1.1 character/reference and exact returned-value contracts."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from redposture_core.discovery_values import iter_json_chunks
from redposture_core.modules.jenkins.discover_agents import AgentXML
from redposture_core.modules.jenkins.xml_stream import BoundedXMLStream
from redposture_core.storage_discovery import DiscoveryCollector


def parse(body, chunk):
    elements, attributes, text = [], [], []
    parser = BoundedXMLStream(
        elements.append, text.append, lambda _tag: None, lambda name, value: attributes.append((name, value))
    )
    try:
        for offset in range(0, len(body), chunk):
            parser.feed(body[offset : offset + chunk])
        parser.finish()
    finally:
        parser.close()
    return elements, attributes, "".join(text)


@pytest.mark.parametrize("chunk", [1, 2, 7, 65_536])
@pytest.mark.parametrize("codepoint", [1, 8, 11, 12, 14, 31, 127, 132, 134, 159])
def test_xml11_restricted_controls_are_valid_only_as_character_references(chunk, codepoint):
    body = (
        f'<?xml version="1.1"?><slave password="a&#x{codepoint:X};b"><name>qa-agent</name>'
        f"<password>a&#{codepoint};b</password></slave>"
    ).encode()
    _elements, attrs, text = parse(body, chunk)
    assert attrs == [("password", "a" + chr(codepoint) + "b")]
    assert text == "qa-agenta" + chr(codepoint) + "b"


@pytest.mark.parametrize("codepoint", [0, 1, 11, 31, 127, 132, 134, 159])
def test_xml11_literal_restricted_controls_are_invalid_including_comments_and_cdata(codepoint):
    literal = chr(codepoint).encode()
    for context in (
        b'<slave a="' + literal + b'"/>',
        b"<slave><![CDATA[" + literal + b"]]></slave>",
        b"<slave><!--" + literal + b"--></slave>",
    ):
        with pytest.raises(ValueError):
            parse(b'<?xml version="1.1"?>' + context, 2)


@pytest.mark.parametrize("version", ["1.0", "1.1"])
@pytest.mark.parametrize("reference", ["&#0;", "&#xD800;", "&#xFFFE;", "&#x110000;"])
def test_invalid_xml_characters_never_become_valid_references(version, reference):
    with pytest.raises(ValueError):
        parse((f'<?xml version="{version}"?><slave a="{reference}"/>').encode(), 1)


@pytest.mark.parametrize("chunk", [1, 2, 11, 65_536])
def test_xml11_line_ends_normalize_raw_input_but_not_character_references(chunk):
    raw = "a\r\nb\r\u0085c\u0085d\u2028e\rf"
    body = (
        '<?xml version="1.1"?><slave a="' + raw + '"><password>' + raw + "&#x85;&#x2028;&#13;</password></slave>"
    ).encode()
    _elements, attrs, text = parse(body, chunk)
    assert attrs == [("a", "a b c d e f")]
    assert text == "a\nb\nc\nd\ne\nf\u0085\u2028\r"


def test_xml10_keeps_nel_and_line_separator_literal_with_no_silent_version_switch():
    for declaration in ("", '<?xml version="1.0"?>'):
        _elements, attrs, text = parse((declaration + '<slave a="a\u0085b\u2028c">a\u0085b\u2028c</slave>').encode(), 1)
        assert attrs == [("a", "a\u0085b\u2028c")]
        assert text == "a\u0085b\u2028c"
    with pytest.raises(ValueError):
        parse(b'<?xml version="1.0"?><slave>&#1;</slave>', 2)


@pytest.mark.parametrize("char", ["\u0085", "\u2028"])
def test_xml11_nel_or_line_separator_inside_declaration_is_fatal(char):
    with pytest.raises(ValueError):
        parse(('<?xml version="1.1"' + char + "?><slave/>").encode(), 1)


@pytest.mark.parametrize("char", ["\u00a0", "\u0085", "\u2028"])
def test_xml10_does_not_treat_general_unicode_whitespace_as_xml_prolog_space(char):
    with pytest.raises(ValueError):
        parse((char + "<slave/>").encode(), 1)


@pytest.mark.parametrize("shape", ["attribute", "env"])
def test_agent_xml11_keeps_full_referenced_control_and_saves_escaped_exact_value(shape):
    ctx = SimpleNamespace(host="qa.invalid", port=8080, args=SimpleNamespace(discover_time=30))
    collector = DiscoveryCollector("jenkins", ctx, {"status": "valid_credentials"})
    reader = AgentXML("qa-agent", collector, "/computer/qa-agent/config.xml")
    if shape == "attribute":
        content = '<launcher password="qa&#x1;literal!42"/>'
    else:
        content = (
            "<nodeProperties><hudson.slaves.EnvironmentVariablesNodeProperty><envVars><tree-map><int>1</int>"
            "<string>DB_PASSWORD</string><string>qa&#x1;literal!42</string>"
            "</tree-map></envVars></hudson.slaves.EnvironmentVariablesNodeProperty></nodeProperties>"
        )
    body = ('<?xml version="1.1"?><slave><name>qa-agent</name>' + content + "</slave>").encode()
    try:
        for start in range(0, len(body), 2):
            reader.feed(body[start : start + 2])
        reader.finish()
    finally:
        reader.close()
    report = collector.result()
    assert [finding["value"] for finding in report["findings"]] == ["qa\x01literal!42"]
    saved = "".join(iter_json_chunks(report))
    assert "\x01" not in saved and "\x1b" not in saved
    assert json.loads(saved)["findings"][0]["value"] == "qa\x01literal!42"
