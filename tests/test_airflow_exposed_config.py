"""Strict read-only exposed server configuration and selected-scope contracts."""

from __future__ import annotations

import gzip
import json
import time
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.clients.airflow_api import AirflowResponse
from redposture_core.modules.airflow import actions, discover


class ConfigClient:
    def __init__(self, payload: Any, *, status=200, raw=False):
        self.body = payload if raw else json.dumps(payload).encode()
        self.status = status
        self.calls = []

    def get_stream(self, path, *, on_chunk, on_response, **kwargs):
        self.calls.append((path, kwargs))
        on_response(self.status, {"Content-Type": "application/json"})
        for start in range(0, len(self.body), 17):
            on_chunk(self.body[start : start + 17])
        return AirflowResponse(self.status, {"Content-Type": "application/json"}, b"")


def read(client, generation, emitted):
    reader = discover.read_exposed_server_config
    return reader(
        client,
        generation,
        deadline=time.monotonic() + 30,
        cancelled=None,
        on_option=lambda path, key, value, section: emitted.append((path, key, value, section)),
    )


@pytest.mark.parametrize("generation", ["v1", "v2"])
def test_uses_exactly_selected_config_generation_once_and_JSON(generation):
    value = "qa-returned-password-full"
    client = ConfigClient({"sections": [{"name": "smtp", "options": [{"key": "smtp_password", "value": value}]}]})
    emitted = []
    outcome = read(client, generation, emitted)
    assert [x[0] for x in client.calls] == ["/api/" + generation + "/config"]
    assert client.calls[0][1]["extra_headers"]["Accept"] == "application/json"
    assert client.calls[0][1]["allow_cross_origin_redirects"] is False
    assert outcome.complete is True and outcome.http_status == 200
    assert emitted == [("$.sections[0].options[0].value", "smtp_password", value, "smtp")]


@pytest.mark.parametrize("generation", ["v1", "v2"])
@pytest.mark.parametrize(
    "payload",
    [
        {"sections": []},
        {"sections": [{"name": "core", "options": []}]},
    ],
)
def test_empty_returned_config_is_complete_without_findings(generation, payload):
    emitted = []
    outcome = read(ConfigClient(payload), generation, emitted)
    assert outcome.complete is True and emitted == []


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"detail": "password=not-config"},
        {"sections": None},
        {"sections": {}},
        {"sections": ["ordinary"]},
        {"sections": [{"name": "core", "options": None}]},
        {"sections": [{"name": "core", "options": [{"key": "password", "value": True}]}]},
    ],
)
def test_wrong_HTTP200_shape_is_not_config_or_auth_proof(payload):
    emitted = []
    outcome = read(ConfigClient(payload), "v2", emitted)
    assert outcome.complete is False and outcome.reason
    assert emitted == []


@pytest.mark.parametrize("status", [401, 403, 404, 405, 429, 501, 503])
def test_error_payload_not_scanned_and_does_not_switch_route(status):
    client, emitted = ConfigClient({"password": "error-body-not-a-secret"}, status=status), []
    outcome = read(client, "v2", emitted)
    assert outcome.complete is False and outcome.http_status == status
    assert not emitted and [x[0] for x in client.calls] == ["/api/v2/config"]


def test_v2_documented_pair_keeps_physical_element_paths_and_original_values():
    client = ConfigClient(
        {
            "sections": [
                {"name": "smtp", "options": [{"key": "smtp_password", "value": ["qa-returned-value", "environment"]}]}
            ]
        }
    )
    emitted = []
    outcome = read(client, "v2", emitted)
    assert outcome.complete is True
    assert emitted == [
        ("$.sections[0].options[0].value[0]", "smtp_password", "qa-returned-value", "smtp"),
        ("$.sections[0].options[0].value[1]", "smtp_password", "environment", "smtp"),
    ]
    # Integration scanner must not label value[1] secret merely from key=password;
    # physical strings stay distinct and are never joined into an invented carrier.


def test_closed_option_prefix_retained_when_later_option_is_incomplete():
    body = b'{"sections":[{"name":"smtp","options":[{"key":"smtp_password","value":"qa-prefix-password"},{"key":"other","value":"unfinished'
    emitted = []
    outcome = read(ConfigClient(body, raw=True), "v1", emitted)
    assert not outcome.complete and outcome.reason
    assert emitted == [("$.sections[0].options[0].value", "smtp_password", "qa-prefix-password", "smtp")]


@pytest.mark.parametrize("selector", [None, "dag", "dagsource", "key", "connection"])
def test_actions_enable_global_config_only_for_unselected_discover(monkeypatch, selector):
    captured = {}
    args = SimpleNamespace(discover=True, **({selector: ["selected"]} if selector else {}))
    ctx = SimpleNamespace(args=args, credential=SimpleNamespace(username=None, password=None), lifecycle_state=None)
    monkeypatch.setattr(actions, "_client_for", lambda *_a, **_kw: object())

    def collect(_client, _generation, config, **_kwargs):
        captured["enabled"] = config.include_server_config
        return {"status": "complete", "finding_count": 0, "findings": []}

    monkeypatch.setattr(actions, "discover_task_logs", collect)
    prior = {"detection_status": "confirmed", "api_generation": "v1", "auth_required": False}
    record = actions.discover_record(ctx, prior)
    assert captured["enabled"] is (selector is None)
    assert record["auth_required"] is False and record["detection_status"] == "confirmed"


@pytest.mark.parametrize(
    "body",
    [
        b'{"sections":[],"sections":[]}',
        b'{"sections":[{"name":"core","name":"smtp","options":[]}]}',
        b'{"sections":[{"name":"core","options":[{"key":"password","key":"ordinary","value":"secret!42"}]}]}',
        b'{"sections":[{"name":"core","options":[{"key":"password","value":"secret!42","value":"other!42"}]}]}',
    ],
)
def test_duplicate_structural_fields_are_ambiguous(body):
    emitted = []
    outcome = read(ConfigClient(body, raw=True), "v2", emitted)
    assert not outcome.complete and outcome.reason
    assert emitted == []


@pytest.mark.parametrize("value", [[], ["one"], ["one", "two", "three"], ["one", True], ["one", {}]])
def test_v2_pair_requires_exactly_two_strings(value):
    emitted = []
    outcome = read(
        ConfigClient({"sections": [{"name": "core", "options": [{"key": "password", "value": value}]}]}), "v2", emitted
    )
    assert not outcome.complete and not emitted


def test_v1_pair_is_not_a_supported_config_value():
    emitted = []
    outcome = read(
        ConfigClient({"sections": [{"name": "core", "options": [{"key": "password", "value": ["one", "two"]}]}]}),
        "v1",
        emitted,
    )
    assert not outcome.complete and not emitted


def test_fields_are_order_independent_even_when_section_identity_follows_options():
    emitted = []
    body = b'{"sections":[{"options":[{"value":"returned!42","key":"smtp_password"}],"name":"smtp"}]}'
    outcome = read(ConfigClient(body, raw=True), "v1", emitted)
    assert outcome.complete
    assert emitted == [("$.sections[0].options[0].value", "smtp_password", "returned!42", "smtp")]


@pytest.mark.parametrize("fault", ["utf8", "json", "gzip", "transport", "truncated"])
def test_fault_retains_only_closed_option_prefix(fault):
    prefix = b'{"sections":[{"name":"smtp","options":[{"key":"smtp_password","value":"closed!42"},'
    body = prefix + (b"\xff" if fault == "utf8" else b'{"key":"next","value":"open')

    class Client(ConfigClient):
        def get_stream(self, path, *, on_chunk, on_response, **kwargs):
            self.calls.append((path, kwargs))
            headers = {"Content-Type": "application/json"}
            data = body
            if fault == "gzip":
                headers["Content-Encoding"] = "gzip"
                data = gzip.compress(body)[:-5]
            on_response(200, headers)
            for start in range(0, len(data), 17):
                on_chunk(data[start : start + 17])
            return AirflowResponse(
                200,
                headers,
                b"",
                transport_error="disconnected" if fault == "transport" else None,
                truncated=fault == "truncated",
            )

    emitted = []
    outcome = read(Client(body, raw=True), "v1", emitted)
    assert not outcome.complete and outcome.reason
    assert emitted == [("$.sections[0].options[0].value", "smtp_password", "closed!42", "smtp")]


def test_expired_deadline_and_cancel_prevent_request():
    reader = discover.read_exposed_server_config
    for deadline, cancelled, expected in [
        (time.monotonic() - 1, None, "discover_time"),
        (None, lambda: True, "cancelled"),
    ]:
        client = ConfigClient({"sections": []})
        outcome = reader(
            client, "v2", deadline=deadline, cancelled=cancelled, on_option=lambda *_: pytest.fail("unexpected value")
        )
        assert not outcome.complete and outcome.reason == expected and not client.calls


@pytest.mark.parametrize("encoding", ["br", "deflate", "gzip, gzip"])
def test_unsupported_encoding_never_scans_body(encoding):
    class Client(ConfigClient):
        def get_stream(self, path, *, on_chunk, on_response, **kwargs):
            self.calls.append((path, kwargs))
            on_response(200, {"Content-Type": "application/json", "Content-Encoding": encoding})
            on_chunk(self.body)
            return AirflowResponse(200, {}, b"")

    emitted = []
    outcome = read(
        Client({"sections": [{"name": "core", "options": [{"key": "password", "value": "body!42"}]}]}), "v2", emitted
    )
    assert not outcome.complete and outcome.reason == "unsupported_encoding" and not emitted


def test_complete_gzip_and_server_masks_are_preserved():
    body = json.dumps(
        {"sections": [{"name": "smtp", "options": [{"key": "smtp_password", "value": "< hidden >"}]}]}
    ).encode()

    class Client(ConfigClient):
        def get_stream(self, path, *, on_chunk, on_response, **kwargs):
            on_response(200, {"Content-Type": "application/json", "Content-Encoding": "gzip"})
            for byte in gzip.compress(body):
                on_chunk(bytes([byte]))
            return AirflowResponse(200, {}, b"")

    emitted = []
    outcome = read(Client(body, raw=True), "v2", emitted)
    assert outcome.complete
    assert emitted == [("$.sections[0].options[0].value", "smtp_password", "< hidden >", "smtp")]


@pytest.mark.parametrize("status", [200, 401, 403, 404, 405, 429, 501, 503])
def test_manifest_counts_one_export_independently_from_options_and_faults(status):
    class Client(ConfigClient):
        def get(self, path, **kwargs):
            self.calls.append((path, kwargs))
            assert path == "/api/v1/dags?limit=100&offset=0"
            return AirflowResponse(200, {}, b'{"dags":[],"total_entries":0}')

    payload = {
        "sections": [
            {
                "name": "smtp",
                "options": [{"key": "smtp_password", "value": "export!42"}, {"key": "ordinary", "value": "safe"}],
            }
        ]
    }
    client = Client(payload, status=status)
    report = discover.discover_task_logs(client, "v1", discover.DiscoverConfig(include_server_config=True))
    row = next(row for row in report["sources"] if row["id"] == "airflow.server_config")
    assert row["requested"] == 1 and row["read"] == int(status == 200)
    assert row["denied"] == int(status in {401, 403})
    assert row["unsupported"] is (status in {404, 405, 501})
    assert row["complete"] is (status == 200)
    assert [finding["value"] for finding in report["findings"]] == (["export!42"] if status == 200 else [])
    if status == 200:
        assert report["findings"][0]["place"] == "/api/v1/config$.sections[0].options[0].value"
    if status == 429:
        assert [call[0] for call in client.calls] == ["/api/v1/config"]


def test_v2_companion_metadata_is_not_semantically_a_password():
    class Client(ConfigClient):
        def get(self, path, **kwargs):
            return AirflowResponse(200, {}, b'{"dags":[],"total_entries":0}')

    payload = {
        "sections": [{"name": "smtp", "options": [{"key": "smtp_password", "value": ["value!42", "environment"]}]}]
    }
    report = discover.discover_task_logs(Client(payload), "v2", discover.DiscoverConfig(include_server_config=True))
    assert [finding["value"] for finding in report["findings"]] == ["value!42"]
    assert report["findings"][0]["place"] == "/api/v2/config$.sections[0].options[0].value[0]"


@pytest.mark.parametrize("explicit", [False, True])
def test_native_airflow_stream_redirect_option_preserves_default_and_selected_actor(explicit):
    from redposture_core.clients.airflow_api import AirflowClient

    class Pool:
        def request_stream(self, method, url, **kwargs):
            self.call = method, url, kwargs
            return SimpleNamespace(
                status=200, headers={}, error=None, request_url=url, final_url=url, redirect_history=(), truncated=False
            )

    pool = Pool()
    client = AirflowClient(
        pool, scheme="https", host="airflow.example", port=8443, base_path="/prefix", bearer_token="selected-jwt"
    )
    client.get_stream(
        "/api/v2/config", on_chunk=lambda _: None, **({"allow_cross_origin_redirects": False} if explicit else {})
    )
    method, url, kwargs = pool.call
    assert method == "GET" and url == "https://airflow.example:8443/prefix/api/v2/config"
    assert kwargs["headers"]["Authorization"] == "Bearer selected-jwt"
    assert kwargs["allow_cross_origin_redirects"] is (not explicit)
    assert kwargs["preserve_authorization_on_cross_origin"] is False
