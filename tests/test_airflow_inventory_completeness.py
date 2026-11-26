"""Existing collection completeness and known totals reach the public readers."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any, cast

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.clients.airflow_api import AirflowClient, AirflowResponse
from redposture_core.modules.airflow import actions, discover, render


class Client:
    def __init__(self, key: str, rows: list[dict[str, Any]], *, incomplete: bool) -> None:
        self.key = key
        self.rows = rows
        self.incomplete = incomplete
        self.calls: list[str] = []

    def get(self, path: str, **_kwargs: Any) -> AirflowResponse:
        self.calls.append(path)
        if self.incomplete and (not self.rows or len(self.calls) > 1):
            return AirflowResponse(http_status=503, headers={}, body=b'{"detail":"temporarily unavailable"}')
        return AirflowResponse(http_status=200, headers={}, body=json.dumps({self.key: self.rows}).encode())


READERS = [
    ("variables", "key", discover.list_variable_keys, "keys"),
    ("connections", "connection_id", discover.list_connections, "connections"),
    ("dags", "dag_id", discover.list_dag_ids, "dags"),
]


@pytest.mark.parametrize("key,identity,reader,output", READERS)
@pytest.mark.parametrize("prefix", [False, True])
def test_incomplete_collection_without_total_never_claims_untruncated(key, identity, reader, output, prefix):
    rows = [{identity: f"known-{n}"} for n in range(100)] if prefix else []
    client = Client(key, rows, incomplete=True)
    result = reader(cast(AirflowClient, client), "v1")
    assert result["count"] == len(rows)
    assert len(result[output]) == len(rows)
    assert result["error"] == "http_503"
    assert result["truncated"] is True
    assert len(client.calls) == (2 if prefix else 1)
    assert all(path.startswith(f"/api/v1/{key}?") for path in client.calls)


@pytest.mark.parametrize("key,identity,reader,output", READERS)
@pytest.mark.parametrize("nonempty", [False, True])
def test_completed_short_collection_keeps_exact_zero_or_positive_count(key, identity, reader, output, nonempty):
    rows = [{identity: "known"}] if nonempty else []
    client = Client(key, rows, incomplete=False)
    result = reader(cast(AirflowClient, client), "v1")
    assert result["count"] == len(rows)
    assert result["total"] == len(rows)
    assert len(result[output]) == len(rows)
    assert result["error"] is None
    assert result["truncated"] is False
    assert len(client.calls) == 1


@pytest.mark.parametrize("key,identity,reader,output", READERS)
@pytest.mark.parametrize("prefix", [False, True])
def test_incomplete_collection_without_server_total_keeps_total_unknown(key, identity, reader, output, prefix):
    rows = [{identity: f"known-{n}"} for n in range(100)] if prefix else []
    client = Client(key, rows, incomplete=True)
    result = reader(cast(AirflowClient, client), "v1")
    assert result["count"] == len(rows)
    assert result["error"] == "http_503"
    assert result["total"] is None
    assert len(client.calls) == (2 if prefix else 1)


@pytest.mark.parametrize("key,identity,reader,output", READERS)
@pytest.mark.parametrize("known_total", [False, True])
def test_explicit_limit_preserves_known_server_total_without_guessing_unknown(
    key, identity, reader, output, known_total
):
    class Limited:
        def __init__(self):
            self.calls = []

        def get(self, path, **_kwargs):
            self.calls.append(path)
            body: dict[str, Any] = {key: [{identity: "known"}]}
            if known_total:
                body["total_entries"] = 3
            return AirflowResponse(http_status=200, headers={}, body=json.dumps(body).encode())

    client = Limited()
    result = reader(cast(AirflowClient, client), "v1", limit=1)
    assert result["count"] == len(result[output]) == 1
    assert result["total"] == (3 if known_total else None)
    assert result["truncated"] is True
    assert result["error"] is None
    assert client.calls == [f"/api/v1/{key}?limit=1&offset=0"]


FIELDS = [
    ("variables", "key", "show_keys", "variable_keys", "variable_keys_error", render._format_show_keys_records),
    (
        "connections",
        "connection_id",
        "show_connections",
        "airflow_connections",
        "connections_error",
        render._format_show_connections_records,
    ),
    ("dags", "dag_id", "show_dags", "dag_ids", "dag_ids_error", render._format_show_dags_records),
]


@pytest.mark.parametrize("key,identity,flag,field,error_field,formatter", FIELDS)
@pytest.mark.parametrize("prefix", [False, True])
def test_actual_data_stage_and_typed_json_keep_observed_count_and_unknown_total(
    monkeypatch,
    key,
    identity,
    flag,
    field,
    error_field,
    formatter,
    prefix,
    tmp_path,
):
    rows = [{identity: f"known-{n}"} for n in range(100)] if prefix else []
    client = Client(key, rows, incomplete=True)
    monkeypatch.setattr(actions, "_client_for", lambda *_a, **_k: client)
    context = SimpleNamespace(
        args=SimpleNamespace(**{flag: True}),
        credential=SimpleNamespace(username=None, password=None),
    )
    result = actions.discover_record(
        context,
        {
            "host": "qa.invalid",
            "port": 8080,
            "detection_status": "confirmed",
            "api_generation": "v1",
            "auth_required": False,
        },
    )
    assert result[field + "_count"] == len(rows)
    assert result[field + "_total"] is None
    assert result[field + "_truncated"] is True
    assert result[error_field] == "http_503"
    record = AuditRecord.from_mapping(result).to_dict()
    saved = tmp_path / "record.json"
    saved.write_text(json.dumps(record))
    public = json.loads(saved.read_text())
    assert public[field + "_total"] is None
    assert public[field + "_count"] == len(rows)
    assert public[field + "_truncated"] is True
    lines = formatter(record, "txt")
    text = "\n".join(lines)
    assert "http_503" in text or "coverage:partial" in text
    assert "total:" not in text  # These sections render observed rows, not a guessed remote total.
    assert "None" not in text and "object at" not in text
    saved_txt = tmp_path / "record.txt"
    saved_txt.write_text(text)
    assert "\x1b" not in text + saved.read_text()
    assert saved_txt.read_text() == text
    assert len(client.calls) == (2 if prefix else 1)
