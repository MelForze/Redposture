"""Native formatter grammar at the real MinIO scanner boundary.

Only the authenticated-byte reader is replaced. No encoder, KDF, AEAD, actor or
transport is mocked as correct by these tests. They do NOT validate cryptography.
Expected recoverable values are the known inputs to the independently pinned
native formatter, not values produced by the candidate parser.
"""

from __future__ import annotations

import hashlib
from types import SimpleNamespace

import pytest

from redposture_core.discovery_text import _Value
from redposture_core.modules.minio import admin_config, admin_discovery, discover

ENV_NAME = "MINIO_IDENTITY_LDAP_LOOKUP_BIND_PASSWORD"
FIELD = "lookup_bind_password"
SUBSYSTEM = "identity_ldap"
PRIOR = "owned-prior-closed!42"
PREFIX = "# " + ENV_NAME + "=" + PRIOR + "\n"


def native_env(value, name=ENV_NAME):
    # MinIO RELEASE.2025-04-22T22-12-26Z config.go AddEnvString,1360-1369:
    # raw entire value follows the first equals; no shell/JSON quoting occurs.
    return "# " + name + "=" + value + "\n"


def native_kv(value):
    # KV.String,264-276: only a space-containing value gets surrounding double
    # quotes. Backslashes/quotes are written literally, without escape decoding.
    rendered = '"' + value + '"' if any(char.isspace() for char in value) else value
    return SUBSYSTEM + " " + FIELD + "=" + rendered + " \n"


def scan_plaintext(monkeypatch, text, chunk_size, *, cancelled=None, on_finding=None, base_url=""):
    wire = text.encode("utf-8")

    def authenticated_reader(_client, *, deadline, cancelled, on_plaintext):
        count = 0
        try:
            for offset in range(0, len(wire), chunk_size):
                part = wire[offset : offset + chunk_size]
                on_plaintext(part)
                count += len(part)
        except admin_config.ConfigDecodeError as exc:
            return admin_config.ConfigRead(False, 200, exc.reason, count, count)
        except UnicodeError:
            return admin_config.ConfigRead(False, 200, "invalid_plaintext", count, count)
        except OSError:
            return admin_config.ConfigRead(False, 200, "storage_failure", count, count)
        return admin_config.ConfigRead(True, 200, None, len(wire), len(wire), hashlib.sha256(wire).hexdigest())

    monkeypatch.setattr(admin_discovery, "read_admin_config", authenticated_reader)
    result = discover.discover_secrets(
        SimpleNamespace(base_url=base_url),
        [],
        include_admin_config=True,
        budget=discover.Budget(time_budget=5, chunk_size=65536),
        cancelled=cancelled,
        on_finding=on_finding,
    )
    source = next(row for row in result.source_manifest.result() if row["id"] == admin_config.SOURCE)
    return result, source, list(result.findings)


def assert_exact_complete(result, source, findings, expected, line=1):
    assert result.coverage_complete and result.partial_reasons == []
    assert source["requested"] == source["read"] == 1
    assert source["complete"] is True and source["denied"] == 0 and source["unsupported"] is False
    assert {row["value"] for row in findings} == {expected}
    assert len(findings) == 1
    assert findings[0]["source_kind"] == "admin_configuration"
    assert findings[0]["place"] == "/minio/admin/v3/config#plaintext:L" + str(line)
    assert findings[0]["plaintext_line"] == line
    assert "bucket" not in findings[0] and "key" not in findings[0]


@pytest.mark.parametrize("chunk_size", [1, 37, 65536])
@pytest.mark.parametrize("value", ["owned-env full!42", "owned-env!42;tail", "owned-env!42,tail"])
def test_native_ENV_is_one_whole_returned_value(monkeypatch, value, chunk_size):
    # ENV grammar is unambiguous for these single physical lines: the first
    # equals separates a known name from the entire remaining raw value.
    result, source, findings = scan_plaintext(monkeypatch, native_env(value), chunk_size)
    assert_exact_complete(result, source, findings, value)


@pytest.mark.parametrize("chunk_size", [1, 37, 65536])
@pytest.mark.parametrize("value", ["owned-kv!42;tail", "owned-kv!42,tail"])
def test_native_unquoted_KV_delimiters_remain_inside_full_value(monkeypatch, value, chunk_size):
    # Native KV.String does not quote semicolons/commas without whitespace.
    result, source, findings = scan_plaintext(monkeypatch, native_kv(value), chunk_size)
    assert_exact_complete(result, source, findings, value)


@pytest.mark.parametrize("chunk_size", [1, 37, 65536])
@pytest.mark.parametrize(
    "value", ["owned quoted space!42", r"owned\literal quoted space!42", "owned quoted space!42\\"]
)
def test_native_quotes_and_backslashes_are_literal_not_JSON_escape_rules(monkeypatch, value, chunk_size):
    # The final value ends in a literal backslash. The formatter still writes
    # its closing quote directly after it; it is not an escaped closing quote.
    result, source, findings = scan_plaintext(monkeypatch, native_kv(value), chunk_size)
    assert_exact_complete(result, source, findings, value)


@pytest.mark.parametrize("chunk_size", [1, 37, 65536])
def test_native_neutral_ordinary_values_have_no_findings(monkeypatch, chunk_size):
    text = (
        "api requests_max=0 requests_deadline=10s \nregion name=qa-east \n# MINIO_SITE_REGION=qa-east neutral region\n"
    )
    result, source, findings = scan_plaintext(monkeypatch, text, chunk_size)
    assert findings == [] and result.coverage_complete and result.partial_reasons == []
    assert source["requested"] == source["read"] == 1 and source["complete"] is True


@pytest.mark.parametrize("chunk_size", [1, 37, 65536])
@pytest.mark.parametrize(
    "tail",
    [
        'identity_ldap lookup_bind_password="owned-open!42',
        'identity_ldap lookup_bind_password="owned-open!42\napi requests_max=0 \n',
        native_kv("owned-multiline!42\napi requests_max=0"),
    ],
)
def test_unclosed_or_multiline_ambiguous_tail_never_claims_a_complete_export(monkeypatch, tail, chunk_size):
    # A multiline raw native value cannot be reconstructed by treating every
    # physical line as an independent complete generic assignment. These cases
    # require honest partial accounting, not a guessed prefix or invented value.
    result, source, findings = scan_plaintext(monkeypatch, PREFIX + tail, chunk_size)
    assert not result.coverage_complete
    assert source["requested"] == 1 and source["read"] == 0 and source["complete"] is False
    assert source["denied"] == 0 and source["unsupported"] is False
    assert result.partial_reasons
    assert {row["value"] for row in findings} == {PRIOR}
    assert findings[0]["place"] == "/minio/admin/v3/config#plaintext:L1"


def test_native_ENV_newline_serialization_is_noninjective_so_has_no_unique_full_value_oracle():
    # This is a formatter limitation, not evidence that the parser can recover
    # the original environment. The SAME text can encode one embedded-newline
    # ENV value or two separate ENV settings. Do not count either interpretation
    # as an independently labelled parser success/failure or demand recovery.
    first = "owned-one!42"
    second = "owned-two!42"
    second_name = "MINIO_IDENTITY_LDAP_USER_DN_SEARCH_BASE_DN"
    one_multiline = native_env(first + "\n# " + second_name + "=" + second)
    two_records = native_env(first) + native_env(second, second_name)
    assert one_multiline == two_records


def test_literal_backslash_semicolon_and_unicode_in_long_ENV_use_disk_value_and_full_field_hint(monkeypatch):
    from redposture_core.discovery_values import DiskBackedText

    value = "owned-env " + "é;raw\\literal," * 12000 + " end!42"
    result, source, findings = scan_plaintext(monkeypatch, native_env(value), 37)
    assert result.coverage_complete and source["read"] == 1 and source["complete"]
    assert len(findings) == 1 and isinstance(findings[0]["value"], DiskBackedText)
    assert "".join(findings[0]["value"].iter_text_chunks()) == value
    assert findings[0]["configuration_field"] == ENV_NAME


def test_long_ENV_identity_has_no_size_cutoff_or_lost_sensitive_field_context(monkeypatch):
    from redposture_core.discovery_values import DiskBackedText

    name = ENV_NAME + "_" + "TARGET_" * 14000
    value = "owned-full-context!42"
    result, source, findings = scan_plaintext(monkeypatch, native_env(value, name), 37)
    assert result.coverage_complete and source["read"] == 1 and source["complete"]
    assert len(findings) == 1
    carrier = findings[0]["value"]
    parts = (carrier,) if isinstance(carrier, str) else carrier.iter_text_chunks()
    decoded = "".join(parts)
    assert decoded == value
    assert len(decoded.encode("utf-8")) == len(value.encode("utf-8"))
    assert hashlib.sha256(decoded.encode("utf-8")).hexdigest() == hashlib.sha256(value.encode("utf-8")).hexdigest()
    assert isinstance(findings[0]["configuration_field"], DiskBackedText)
    assert "".join(findings[0]["configuration_field"].iter_text_chunks()) == name
    assert findings[0]["object_path"] == "$"


def test_two_same_values_in_different_fields_keep_both_occurrences(monkeypatch):
    value = "owned-pair!42"
    text = SUBSYSTEM + " lookup_bind_password=" + value + " client_secret=" + value + " \n"
    result, source, findings = scan_plaintext(monkeypatch, text, 37)
    assert result.coverage_complete and source["read"] == 1 and source["complete"]
    assert len(findings) == 1 and findings[0]["value"] == value and findings[0]["occurrence_count"] == 2
    assert {row["configuration_field"] for row in findings[0]["locations"]} == {FIELD, "client_secret"}


def test_closed_unquoted_field_survives_later_ambiguous_field_on_same_line(monkeypatch):
    value = "owned-before-tail!42"
    text = SUBSYSTEM + " lookup_bind_password=" + value + ' user_dn_search_filter="unterminated\n'
    result, source, findings = scan_plaintext(monkeypatch, text, 37)
    assert not result.coverage_complete and source["read"] == 0 and not source["complete"]
    assert {row["value"] for row in findings} == {value}


def test_ambiguous_inner_raw_quotes_never_publish_a_guessed_quoted_prefix(monkeypatch):
    # KV.String writes inner quotes literally. A generic quote escape grammar
    # cannot safely infer that the first apparent closing quote ends this value.
    text = PREFIX + native_kv('owned "quoted" space!42')
    result, source, findings = scan_plaintext(monkeypatch, text, 37)
    assert not result.coverage_complete and source["read"] == 0 and not source["complete"]
    assert {row["value"] for row in findings} == {PRIOR}


def test_storage_failure_in_later_long_line_preserves_closed_prior_value(monkeypatch):
    class FailingValue(_Value):
        def append(self, text):
            if self.length + len(text) > 131072:
                raise OSError("owned plaintext spool fault")
            return super().append(text)

    monkeypatch.setattr(admin_discovery, "_Value", FailingValue)
    text = PREFIX + native_env("owned-long " + "x" * 200000 + " end!42")
    result, source, findings = scan_plaintext(monkeypatch, text, 65536)
    assert not result.coverage_complete and source["read"] == 0 and not source["complete"]
    assert {row["value"] for row in findings} == {PRIOR}
    assert "admin_configuration:storage_failure" in result.partial_reasons


def test_cancel_after_closed_line_prevents_later_field_and_keeps_prior_value(monkeypatch):
    stopped = False

    def finding(_row):
        nonlocal stopped
        stopped = True
        return False

    result, source, findings = scan_plaintext(
        monkeypatch, PREFIX + native_env("owned-later!42"), 37, cancelled=lambda: stopped, on_finding=finding
    )
    assert not result.coverage_complete and source["read"] == 0 and not source["complete"]
    assert {row["value"] for row in findings} == {PRIOR}
    assert "admin_configuration:cancelled" in result.partial_reasons


def test_physical_place_preserves_original_base_path_prefix(monkeypatch):
    result, source, findings = scan_plaintext(
        monkeypatch, native_env("owned-route!42"), 37, base_url="https://owned.invalid:9443/prefix"
    )
    assert result.coverage_complete and source["read"] == 1
    assert findings[0]["value"] == "owned-route!42"
    assert findings[0]["place"] == "/prefix/minio/admin/v3/config#plaintext:L1"
