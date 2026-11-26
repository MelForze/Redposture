"""Disk ownership, typed-prefix, ambiguity and Airflow output regressions."""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

import pytest

from redposture_core.clients.airflow_api import AirflowResponse
from redposture_core.discovery_rendering import format_discovery_finding_line
from redposture_core.discovery_rules import analyze_value
from redposture_core.discovery_values import DiskBackedText
from redposture_core.modules.airflow import config_reader, discover, render
from tests.test_airflow_exposed_config import ConfigClient, read
from tests.test_airflow_render import _Console


def test_large_option_value_key_and_late_section_name_keep_independent_leases():
    value, key, section = "returned-" + "Ab9xQ7" * 12_000, "smtp_password" + "_" * 70_000, "smtp" + "_" * 70_000
    body = json.dumps({"sections": [{"options": [{"value": value, "key": key}], "name": section}]}).encode()
    emitted = []
    outcome = read(ConfigClient(body, raw=True), "v2", emitted)
    assert outcome.complete and outcome.options_read == 1
    path, actual_key, actual_value, actual_section = emitted[0]
    assert path == "$.sections[0].options[0].value"
    for actual, expected in [(actual_key, key), (actual_value, value), (actual_section, section)]:
        assert isinstance(actual, DiskBackedText)
        assert actual.digest == hashlib.sha256(expected.encode()).hexdigest()
        assert actual.byte_length == len(expected.encode())
        actual.close()


def test_many_pending_options_before_section_name_do_not_change_source_units():
    payload = {
        "sections": [
            {"options": [{"key": f"neutral_{index}", "value": "ordinary"} for index in range(1_000)], "name": "core"}
        ]
    }
    emitted = []
    outcome = read(ConfigClient(payload), "v2", emitted)
    assert outcome.complete and outcome.options_read == len(emitted) == 1_000
    assert emitted[0] == ("$.sections[0].options[0].value", "neutral_0", "ordinary", "core")
    assert emitted[-1] == ("$.sections[0].options[999].value", "neutral_999", "ordinary", "core")


@pytest.mark.parametrize(
    "payload",
    [
        {
            "sections": [
                {
                    "name": "core",
                    "options": [
                        {"key": "password", "value": "closed!42"},
                        {"key": "password", "value": "ambiguous!42"},
                    ],
                }
            ]
        },
        {
            "sections": [
                {"name": "core", "options": [{"key": "password", "value": "closed!42"}]},
                {"name": "core", "options": [{"key": "password", "value": "ambiguous!42"}]},
            ]
        },
    ],
)
def test_duplicate_semantic_identities_report_partial_and_keep_closed_prefix(payload):
    emitted = []
    outcome = read(ConfigClient(payload), "v2", emitted)
    assert not outcome.complete and outcome.reason == "invalid_configuration"
    assert emitted == [("$.sections[0].options[0].value", "password", "closed!42", "core")]


def test_disk_failure_releases_open_value_and_retains_committed_prefix(monkeypatch):
    paths = []

    class FailingText(DiskBackedText):
        def __init__(self):
            super().__init__()
            paths.append(self.path)

        def append_text(self, text):
            super().append_text(text)
            raise OSError("owned disk full")

    monkeypatch.setattr(config_reader, "DiskBackedText", FailingText)
    payload = {
        "sections": [
            {
                "name": "core",
                "options": [{"key": "password", "value": "closed!42"}, {"key": "next", "value": "a" * 80_000}],
            }
        ]
    }
    emitted = []
    outcome = read(ConfigClient(payload), "v2", emitted)
    assert not outcome.complete and outcome.reason == "storage_failure"
    assert emitted == [("$.sections[0].options[0].value", "password", "closed!42", "core")]
    assert paths and all(not Path(path).exists() for path in paths)


def test_native_style_exception_normalization_keeps_cancellation_category():
    emitted = []

    class Client(ConfigClient):
        def get_stream(self, path, *, on_chunk, on_response, **kwargs):
            on_response(200, {"Content-Type": "application/json"})
            try:
                on_chunk(self.body)
            except Exception:
                return AirflowResponse(200, {}, b"", transport_error="normalized callback", truncated=True)
            return AirflowResponse(200, {}, b"")

    client = Client(
        {
            "sections": [
                {
                    "name": "core",
                    "options": [{"key": "password", "value": "closed!42"}, {"key": "next", "value": "never!42"}],
                }
            ]
        }
    )
    outcome = config_reader.read_exposed_server_config(
        client,
        "v2",
        deadline=time.monotonic() + 10,
        cancelled=lambda: bool(emitted),
        on_option=lambda *row: emitted.append(row),
    )
    assert not outcome.complete and outcome.reason == "cancelled"
    assert emitted == [("$.sections[0].options[0].value", "password", "closed!42", "core")]


@pytest.mark.parametrize("mask", ["< hidden >", "********", "REDACTED"])
def test_returned_server_masks_are_read_without_invented_secret_findings(mask):
    class Client(ConfigClient):
        def get(self, path, **kwargs):
            return AirflowResponse(200, {}, b'{"dags":[],"total_entries":0}')

    report = discover.discover_task_logs(
        Client({"sections": [{"name": "smtp", "options": [{"key": "smtp_password", "value": mask}]}]}),
        "v2",
        discover.DiscoverConfig(include_server_config=True),
    )
    assert not report["findings"]
    row = next(row for row in report["sources"] if row["id"] == "airflow.server_config")
    assert row["read"] == 1 and row["complete"] is True


def test_config_findings_use_airflow_palette_and_plain_saved_carrier():
    place = "/api/v2/config$.sections[0].options[0].value"
    line = format_discovery_finding_line(
        "AIRFLOW", "owned.invalid", 8080, finding_type="password", severity="high", value="closed!42", place=place
    )
    console = _Console()
    assert render._render_colored_airflow_line(console, line)
    assert "<true_red>[!]</true_red>" in console.lines[0]
    assert '<orange>Pass Value="closed!42" Place="' + place + '"</orange>' in console.lines[0]
    assert "\x1b" not in line and "\x1b" not in json.dumps({"value": "closed!42", "place": place})


@pytest.mark.parametrize("disk", [False, True])
@pytest.mark.parametrize("value", ["< hidden >", "hidden", "hidden-in-real-password!42"])
def test_server_mask_is_distinct_from_generic_unavailable_value_policy(monkeypatch, value, disk):
    emitted, scanned = [], []
    native_reader = discover.read_exposed_server_config
    generic_scan = discover._scan_portioned_value

    def reader(*args, on_option, **kwargs):
        def option(path, key, actual, section):
            emitted.append(actual)
            if not disk:
                return on_option(path, key, actual, section)
            # The native small scalar is inline. Force the equivalent disk
            # carrier only at the reader/scanner boundary to cover the local
            # exact sentinel digest check and generic disk confirmation.
            retained = DiskBackedText()
            retained.append_text(actual)
            retained.finish()
            try:
                return on_option(path, key, retained, section)
            finally:
                retained.close()

        return native_reader(*args, on_option=option, **kwargs)

    def scan(actual, *args, **kwargs):
        scanned.append(
            (
                isinstance(actual, DiskBackedText),
                "".join(actual.iter_text_chunks()) if isinstance(actual, DiskBackedText) else actual,
            )
        )
        return generic_scan(actual, *args, **kwargs)

    monkeypatch.setattr(discover, "read_exposed_server_config", reader)
    monkeypatch.setattr(discover, "_scan_portioned_value", scan)

    class Client(ConfigClient):
        def get(self, path, **kwargs):
            return AirflowResponse(200, {}, b'{"dags":[],"total_entries":0}')

    report = discover.discover_task_logs(
        Client({"sections": [{"name": "smtp", "options": [{"key": "smtp_password", "value": value}]}]}),
        "v2",
        discover.DiscoverConfig(include_server_config=True),
    )
    assert emitted == [value], "the reader must preserve the exact returned scalar"
    source = next(row for row in report["sources"] if row["id"] == "airflow.server_config")
    assert source["read"] == 1 and source["complete"] is True
    if value == "< hidden >":
        assert scanned == [] and not report["findings"]
    elif value == "hidden":
        assert scanned == [(disk, value)], "bare hidden reaches the existing generic policy"
        indicators = analyze_value(value, path="smtp_password")
        assert len(indicators) == 1 and indicators[0].secret_type == "secret_indicator"
        assert indicators[0].available is False and indicators[0].value == ""
        assert "placeholder" in indicators[0].detectors
        assert not report["findings"], "an unavailable indicator must not become a fabricated secret"
    else:
        assert scanned == [(disk, value)]
        findings = list(report["findings"])
        assert len(findings) == 1
        actual = findings[0]["value"]
        assert ("".join(actual.iter_text_chunks()) if isinstance(actual, DiskBackedText) else actual) == value
        assert findings[0]["place"] == "/api/v2/config$.sections[0].options[0].value"
