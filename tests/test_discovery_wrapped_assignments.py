"""Whole quoted assignments cannot leak their delimiter or vary by source size."""

from __future__ import annotations

import pytest

from redposture_core.discovery_engine import _scan_text_chunks
from redposture_core.discovery_rules import analyze_value
from redposture_core.discovery_values import DiskBackedText


def plain(value):
    return "".join(value.iter_text_chunks()) if isinstance(value, DiskBackedText) else value


@pytest.mark.parametrize("quote", ["'", '"'])
@pytest.mark.parametrize("tail", [";", ")", ",", "\n", ""])
def test_closed_outer_assignment_has_exact_value(quote, tail):
    body = "SELECT " + quote + "password=qa-wrapped-only!42" + quote + tail
    got = {plain(x.value) for x in analyze_value(body) if x.available}
    assert got == {"qa-wrapped-only!42"}


@pytest.mark.parametrize("portion", [1, 3, 64, 65536])
@pytest.mark.parametrize("length", [20, 70000])
def test_outer_assignment_scalar_and_chunks_agree(portion, length):
    secret = "qaWrap7_" + ("Ab09" * (length // 4))
    body = "SELECT 'password=" + secret + "');"
    small = {plain(x.value) for x in analyze_value(body) if x.available}
    found, _complete = _scan_text_chunks((body[i : i + portion] for i in range(0, len(body), portion)), "$", 64)
    assert {plain(x.value) for x in found} == small == {secret}


@pytest.mark.parametrize("quote", ["'", '"'])
def test_unclosed_whole_assignment_does_not_confirm_candidate(quote):
    body = "SELECT " + quote + "password=qa-unfinished-only!42"
    assert not [x for x in analyze_value(body) if x.available]
    found, _complete = _scan_text_chunks(iter([body]), "$", 64)
    assert not list(found)


@pytest.mark.parametrize(
    "password", ["O'Reilly-own!42", 'has"double-own!42', r"back\slash-own!42", r"back\'apostrophe-own!42"]
)
def test_bare_password_keeps_real_quotes_and_backslashes(password):
    body = "password=" + password + "\n"
    assert {plain(x.value) for x in analyze_value(body) if x.available} == {password}
    found, _complete = _scan_text_chunks((body[i : i + 3] for i in range(0, len(body), 3)), "$", 64)
    assert {plain(x.value) for x in found} == {password}


@pytest.mark.parametrize(
    "body,expected",
    [
        ('"password"=bare-owned!42', "bare-owned!42"),
        ("'password'=bare-owned!42", "bare-owned!42"),
        ("SELECT 'password=\"inside-owned!42\"';", "inside-owned!42"),
        ("SELECT \"password='inside-owned!42'\";", "inside-owned!42"),
        ("SELECT 'password=O''Reilly-owned!42';", "O'Reilly-owned!42"),
        (r"SELECT 'password=back\slash-owned!42';", r"back\slash-owned!42"),
        (r"SELECT 'password=back\'quote-owned!42';", r"back\'quote-owned!42"),
    ],
)
def test_quoted_keys_value_quotes_and_established_wrapper_grammar(body, expected):
    assert {plain(x.value) for x in analyze_value(body) if x.available} == {expected}
    found, _complete = _scan_text_chunks((body[i : i + 3] for i in range(0, len(body), 3)), "$", 64)
    assert {plain(x.value) for x in found} == {expected}


def test_quote_followed_by_identifier_does_not_confirm_wrapped_prefix():
    body = "SELECT 'password=not-complete'glued"
    assert not [x for x in analyze_value(body) if x.available]
    found, _complete = _scan_text_chunks((body[i : i + 3] for i in range(0, len(body), 3)), "$", 64)
    assert not list(found)
