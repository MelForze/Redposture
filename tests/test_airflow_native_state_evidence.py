"""Complete native Airflow resource evidence, typed rows and full diagnostics."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.clients.airflow_api import AirflowResponse
from redposture_core.console import Console
from redposture_core.modules.airflow import actions, render
from redposture_core.modules.airflow.types import AirflowDetection


@pytest.mark.parametrize(
    "collection,field", [("dags", "dag_id"), ("variables", "key"), ("connections", "connection_id")]
)
@pytest.mark.parametrize("identifier", [None, False, 7, "", {}, []])
def test_malformed_resource_row_cannot_prove_permission_or_count(collection: str, field: str, identifier: Any) -> None:
    body = json.dumps({collection: [{field: identifier}], "total_entries": 1}).encode()
    reply = AirflowResponse(200, {}, body)
    access = actions._resource_access_from_response(reply, collection)
    assert access.status == "unknown" and access.count is None and access.error == "invalid_collection"
    assert access.error_detail and body.decode() in access.error_detail
    if collection == "dags":
        assert not actions._looks_like_dag_collection(reply)


@pytest.mark.parametrize(
    "collection,field", [("dags", "dag_id"), ("variables", "key"), ("connections", "connection_id")]
)
@pytest.mark.parametrize("identifier", ["", " padded Δ /name "])
def test_real_empty_and_exact_identifiers_remain_valid(collection: str, field: str, identifier: str) -> None:
    rows = [] if identifier == "" else [{field: identifier}]
    reply = AirflowResponse(200, {}, json.dumps({collection: rows, "total_entries": len(rows)}).encode())
    access = actions._resource_access_from_response(reply, collection)
    assert access.status == "allowed" and access.count == len(rows)
    if collection == "dags":
        assert actions._looks_like_dag_collection(reply)


@pytest.mark.parametrize("collection", ["dags", "variables", "connections"])
@pytest.mark.parametrize("status", [401, 403])
@pytest.mark.parametrize("fault", ["complete", "truncated", "error"])
def test_incomplete_resource_denial_is_unknown_with_full_reason(collection: str, status: int, fault: str) -> None:
    body = json.dumps({"detail": "full native reason " + "x" * 260}).encode()
    reply = AirflowResponse(
        status,
        {},
        body,
        truncated=fault == "truncated",
        transport_error="connection reset" if fault == "error" else None,
    )
    access = actions._resource_access_from_response(reply, collection)
    assert access.status == ("denied" if fault == "complete" else "unknown") and access.count is None
    assert access.error_detail and body.decode() in access.error_detail
    if fault == "truncated":
        assert access.error == "response_truncated" and "response_truncated" in access.error_detail
    if fault == "error":
        assert access.error == "transport_error" and "connection reset" in access.error_detail


@pytest.mark.parametrize("generation", ["v1", "v2"])
@pytest.mark.parametrize("status", [200, 401, 403, 429])
@pytest.mark.parametrize("fault", ["complete", "truncated"])
def test_anonymous_probe_and_record_keep_full_unknown_reasons(
    monkeypatch: Any, generation: str, status: int, fault: str
) -> None:
    body = json.dumps({"detail": "full native reason " + "x" * 260}).encode()
    if status == 200:
        body = b'{"dags":[],"total_entries":0}'

    class Client:
        def get(self, path: str, **kwargs: Any) -> AirflowResponse:
            if "/dags" in path:
                return AirflowResponse(status, {}, body, truncated=fault == "truncated")
            collection = "variables" if "/variables" in path else "connections"
            return AirflowResponse(200, {}, json.dumps({collection: [], "total_entries": 0}).encode())

    client = Client()
    result = actions.classify_anonymous(client, generation)
    expected = None if fault == "truncated" or status == 429 else status != 200
    assert result.auth_required is expected and result.dags_allowed is (None if expected is None else not expected)
    assert result.keys_allowed is True and result.connections_allowed is True
    debug: list[str] = []
    monkeypatch.setattr(actions, "_client_for", lambda _ctx: client)
    monkeypatch.setattr(
        actions, "detect_airflow", lambda *_args, **_kwargs: AirflowDetection("confirmed", generation, "2.9.2")
    )
    ctx = SimpleNamespace(host="qa.invalid", port=8080, args=SimpleNamespace(), debug_emit=debug.append)
    record = actions.detect_record(ctx)
    if expected is None:
        assert body.decode() in record["anonymous_resource_errors"]["dags"]
        assert any(body.decode() in message for message in debug)
    assert "\x1b" not in json.dumps(record)


@pytest.mark.parametrize("value,color", [(True, "true_red"), (False, "bright_green"), (None, "orange")])
@pytest.mark.parametrize(
    "field,label",
    [
        ("auth_required", "auth required"),
        ("dags_allowed", "Dags allowed"),
        ("keys_allowed", "Keys allowed"),
        ("connections_allowed", "Connections allowed"),
    ],
)
def test_resource_boolean_palette_and_compact_unknown(
    monkeypatch: Any, capsys: Any, value: Any, color: str, field: str, label: str
) -> None:
    styles: list[tuple[str, str]] = []
    console = Console(no_color=True)

    def paint(text: str, style: str, _stream: Any) -> str:
        styles.append((text, style))
        return text

    monkeypatch.setattr(console, "_paint", paint)
    record = {
        "host": "qa.invalid",
        "port": 8080,
        "detection_status": "confirmed",
        field: value,
        "anonymous_resource_errors": {"dags": "full reason " + "x" * 300},
    }
    line = render._format_detect_record(record, "txt")
    assert render._render_colored_airflow_line(console, line)
    expected = ("bright_green" if value else "true_red") if field == "auth_required" and value is not None else color
    assert any(
        f"{label}:{value if value is not None else 'unknown'}" in text and style == expected for text, style in styles
    )
    assert "full reason" not in line and "\x1b" not in line + capsys.readouterr().out + json.dumps(record)
