"""Identity, catalogue and selected-key evidence are independent in etcd."""

from __future__ import annotations

import base64
import json
import time
import urllib.error
from typing import Any

import pytest

from redposture_core import stage_etcd as etcd
from redposture_core.console import Console


def _encoded(value: str) -> str:
    return base64.b64encode(value.encode()).decode()


def _audit(
    monkeypatch: pytest.MonkeyPatch, *, catalogue: Any, mixed: bool = False, key: str | None = None
) -> dict[str, Any]:
    def request(_host: str, _port: int, _method: str, path: str, _timeout: float, **kwargs: Any) -> tuple[int, str]:
        if path == "/version":
            return 200, '{"etcdserver":"3.5.14","etcdcluster":"3.5.0"}'
        if path == "/v2/keys?recursive=true":
            return (
                (200, '{"action":"get","node":{"dir":true,"nodes":[{"key":"/v2","value":"one"}]}}')
                if mixed
                else (404, "{}")
            )
        if path.startswith("/v2/keys/"):
            return 404, '{"errorCode":100,"message":"Key not found","cause":"/selected","index":3}'
        if path == "/v3/auth/status":
            return 200, '{"enabled":true}'
        if path == "/v3/auth/authenticate":
            return 200, '{"token":"verified-reader"}'
        if path == "/v3/kv/range":
            assert kwargs.get("auth_token") == "verified-reader"
            if kwargs.get("payload", {}).get("count_only"):
                if isinstance(catalogue, BaseException):
                    raise catalogue
                return catalogue
            if key:
                return 200, json.dumps(
                    {"kvs": [{"key": _encoded(key), "value": _encoded("<not found>")}], "count": "1"}
                )
            return 403, '{"code":7,"message":"etcdserver: permission denied"}'
        raise AssertionError(path)

    monkeypatch.setattr(etcd, "_http_json_request", request)
    return etcd._audit_etcd_host("127.0.0.1", 2379, 1, 0, False, False, key, username="reader", password="secret")


@pytest.mark.parametrize(
    ("catalogue", "access", "count"),
    [
        ((403, '{"code":7,"message":"etcdserver: permission denied"}'), False, None),
        ((401, '{"code":16,"message":"invalid auth token"}'), False, None),
        ((503, '{"code":14,"message":"unavailable"}'), None, None),
        ((429, "rate limited"), None, None),
        ((200, "{}"), None, None),
        ((200, '{"status":"ok"}'), None, None),
        ((200, '{"count":false}'), None, None),
        ((200, '{"header":{"revision":"3"}}'), True, 0),
        ((200, '{"count":"3"}'), True, 3),
        (urllib.error.URLError("reset after successful login"), None, None),
    ],
)
def test_identity_does_not_prove_catalogue_read(
    monkeypatch: pytest.MonkeyPatch, catalogue: Any, access: bool | None, count: int | None
) -> None:
    record = _audit(monkeypatch, catalogue=catalogue)
    assert record["provided_credentials_ok"] is True
    assert record["credential_attempts"][0]["ok"] is True
    assert record["api_has_access"] == {"v2": None, "v3": access}
    assert record["key_count"] == count
    assert record["credential_attempts"][0]["credential_capabilities"]["key_count"] == count
    if count is None:
        assert record["key_count_error"]


def test_selected_v3_value_wins_over_v2_absence_even_when_value_equals_display_sentinel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    record = _audit(
        monkeypatch, catalogue=(403, '{"code":7,"message":"permission denied"}'), mixed=True, key="/selected"
    )
    assert record["provided_credentials_ok"] is True
    assert record["api_has_access"] == {"v2": True, "v3": False}
    assert record["key_count"] is None  # A known v2 count cannot stand in for the denied v3 catalogue.
    assert record["query_key_entries_by_api"]["v2"]["found"] is False
    assert record["query_key_entries_by_api"]["v3"]["found"] is True
    assert record["query_key_entry"] == {
        "key": "/selected",
        "value": "<not found>",
        "error": None,
        "found": True,
        "api": "v3",
    }
    assert record["query_key_value"] == "/selected:<not found>"


@pytest.mark.parametrize(
    "body",
    [
        "{}",
        '{"kvs":"not an array"}',
        '{"kvs":[null]}',
        '{"kvs":[{"key":"L290aGVy","value":"eA=="}]}',
        '{"kvs":[{"key":"L2tleQ=="},{"key":"L2tleQ=="}]}',
    ],
)
def test_malformed_or_wrong_selected_key_is_not_absence(monkeypatch: pytest.MonkeyPatch, body: str) -> None:
    monkeypatch.setattr(etcd, "_http_json_request", lambda *_args, **_kwargs: (200, body))
    entry, error = etcd._dump_v3_key("127.0.0.1", 2379, "/key", 1)
    assert entry is None
    assert error


@pytest.mark.parametrize("body", ['{"header":{"revision":"3"}}', '{"kvs":[],"count":"0"}'])
def test_completed_empty_range_has_explicit_absence(monkeypatch: pytest.MonkeyPatch, body: str) -> None:
    monkeypatch.setattr(etcd, "_http_json_request", lambda *_args, **_kwargs: (200, body))
    entry, error = etcd._dump_v3_key("127.0.0.1", 2379, "/key", 1)
    assert error is None
    assert entry == {"key": "/key", "value": "<not found>", "error": None, "found": False}


@pytest.mark.parametrize("body", ["{}", '{"kvs":"bad"}', '{"kvs":[null]}'])
def test_malformed_whole_range_is_not_empty_catalogue(monkeypatch: pytest.MonkeyPatch, body: str) -> None:
    monkeypatch.setattr(etcd, "_http_json_request", lambda *_args, **_kwargs: (200, body))
    entries, error = etcd._dump_v3_all("127.0.0.1", 2379, 1)
    assert entries is None
    assert error


@pytest.mark.parametrize("body", ["", "{}", "<html>gateway route not found</html>"])
def test_v2_gateway_404_is_not_key_absence(monkeypatch: pytest.MonkeyPatch, body: str) -> None:
    monkeypatch.setattr(etcd, "_http_json_request", lambda *_args, **_kwargs: (404, body))
    entry, error = etcd._dump_v2_key("127.0.0.1", 2379, "/key", 1)
    assert entry is None
    assert error


@pytest.mark.parametrize("error", ["HTTP 503", "authentication required", "range malformed " + "detail " * 100])
def test_data_error_preserves_identity_and_is_not_reported_as_completed(
    monkeypatch: pytest.MonkeyPatch, error: str
) -> None:
    record = {
        "host": "127.0.0.1",
        "port": 2379,
        "is_etcd": True,
        "status": "valid_credentials",
        "auth_required": True,
        "provided_credentials_ok": True,
        "api_has_access": {"v2": None, "v3": None},
        "key_count_error": error,
        "show_keys": True,
        "dump_error": error,
        "error": error,
    }
    monkeypatch.setattr(etcd, "_audit_etcd_host", lambda *_args, **_kwargs: dict(record))
    debug: list[str] = []
    result = etcd._call_audit_etcd_host_with_stage_debug(
        "127.0.0.1", 2379, 1, 0, True, False, None, run_deep_checks=True, debug=True, debug_emit=debug.append
    )
    stages = {item["stage_name"]: item for item in result["stages"]}
    assert result["provided_credentials_ok"] is True
    assert stages["auth_inference_credentials"]["result"] == "ok"
    assert stages["data"]["result"] == "partial"
    assert stages["data"]["error"] == error
    assert any(error in line for line in debug)


def test_unavailable_verifier_does_not_complete_auth_inference(monkeypatch: pytest.MonkeyPatch) -> None:
    record = {
        "host": "127.0.0.1",
        "port": 2379,
        "is_etcd": True,
        "status": "auth_required",
        "auth_required": True,
        "provided_credentials_ok": None,
        "credential_attempts": [
            {"username": "reader", "password": "secret", "ok": None, "error": "authenticate returned status 503"}
        ],
    }
    monkeypatch.setattr(etcd, "_audit_etcd_host", lambda *_args, **_kwargs: dict(record))
    result = etcd._call_audit_etcd_host_with_stage_debug(
        "127.0.0.1", 2379, 1, 0, False, False, None, run_deep_checks=True, debug=False, debug_emit=None
    )
    stages = {item["stage_name"]: item for item in result["stages"]}
    assert result["auth_required"] is True
    assert stages["auth_inference_credentials"]["result"] == "partial"
    assert stages["auth_inference_credentials"]["error"] == "authenticate returned status 503"


@pytest.mark.parametrize("status", ["fail", "unknown_auth", "skipped", "auth_required"])
def test_runtime_unknown_attempt_is_not_a_rejected_pair(status: str) -> None:
    record = {
        "host": "127.0.0.1",
        "port": 2379,
        "attempted_credentials": [
            {
                "username": "reader",
                "password": "secret",
                "status": status,
                "provided_credentials_ok": None,
                "error": "verification unavailable",
            }
        ],
    }
    assert etcd._format_credential_attempts_records(record, "txt") == []


@pytest.mark.parametrize("verdict", [True, False])
def test_runtime_pair_uses_explicit_verdict(verdict: bool) -> None:
    record = {
        "host": "127.0.0.1",
        "port": 2379,
        "attempted_credentials": [
            {"username": "reader", "password": "secret", "status": "auth_required", "provided_credentials_ok": verdict}
        ],
    }
    lines = etcd._format_credential_attempts_records(record, "txt")
    assert len(lines) == 1
    assert ("[+]" if verdict else "[-]") in lines[0]


@pytest.mark.parametrize(
    "node",
    [
        {},
        {"dir": "false", "nodes": []},
        {"dir": True, "nodes": "bad"},
        {"dir": True, "nodes": [None]},
        {"dir": True, "nodes": [{}]},
    ],
)
def test_malformed_v2_tree_cannot_prove_zero_keys(node: Any) -> None:
    assert etcd._count_v2_keys(json.dumps({"node": node})) is None


@pytest.mark.parametrize(
    "item",
    [
        {"key": "!!L2tleQ==", "value": "eA=="},
        {"key": "L2tleQ==", "value": "!!"},
        {"key": "L2tleQ==", "value": 42},
        {"key": "L2tleQ==", "value": None},
    ],
)
def test_selected_v3_invalid_encoding_is_not_a_completed_value(monkeypatch: pytest.MonkeyPatch, item: Any) -> None:
    monkeypatch.setattr(etcd, "_http_json_request", lambda *_args, **_kwargs: (200, json.dumps({"kvs": [item]})))
    entry, error = etcd._dump_v3_key("127.0.0.1", 2379, "/key", 1)
    assert entry is None
    assert error


def test_whole_range_retains_completed_keys_before_a_malformed_row(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        etcd, "_http_json_request", lambda *_args, **_kwargs: (200, '{"kvs":[{"key":"L2tleQ==","value":"eA=="},null]}')
    )
    entries, error = etcd._dump_v3_all("127.0.0.1", 2379, 1)
    assert entries == [{"key": "/key", "value": "x", "error": None}]
    assert error == "/v3/kv/range returned invalid key-value entry"


@pytest.mark.parametrize("value", ["unknown", "false", 0, 1, {}, []])
def test_runtime_nonboolean_verdict_is_not_an_accepted_pair(value: Any) -> None:
    record = {
        "host": "127.0.0.1",
        "port": 2379,
        "attempted_credentials": [
            {
                "username": "reader",
                "password": "secret",
                "status": "valid_credentials",
                "provided_credentials_ok": value,
            }
        ],
    }
    assert etcd._format_credential_attempts_records(record, "txt") == []


def test_v2_selected_read_cannot_substitute_another_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        etcd, "_http_json_request", lambda *_args, **_kwargs: (200, '{"node":{"key":"/other","value":"secret"}}')
    )
    entry, error = etcd._dump_v2_key("127.0.0.1", 2379, "/key", 1)
    assert entry is None
    assert error == "selected_key_mismatch"


def test_transport_failure_does_not_prove_catalogue_denial(monkeypatch: pytest.MonkeyPatch) -> None:
    def unavailable(*_args: Any, **_kwargs: Any) -> Any:
        raise TimeoutError("before fingerprint")

    monkeypatch.setattr(etcd, "_http_json_request", unavailable)
    record = etcd._audit_etcd_host("127.0.0.1", 2379, 1, 0, False, False, None)
    assert record["is_etcd"] is False
    assert record["api_has_access"] == {"v2": None, "v3": None}


@pytest.mark.parametrize(
    ("verdict", "count", "count_color"),
    [(True, 0, "bright_green"), (True, 7, "true_red"), (True, None, "orange"), (False, None, None)],
)
def test_scoped_pair_palette_and_plain_outputs(
    verdict: bool, count: int | None, count_color: str | None, capsys: pytest.CaptureFixture[str]
) -> None:
    class Painter:
        def __init__(self) -> None:
            self.calls: list[tuple[str, str]] = []

        def _paint(self, text: str, color: str, _stream: Any) -> str:
            self.calls.append((text, color))
            return text

        def plain(self, _text: str) -> None:
            pass

    record = {
        "host": "127.0.0.1",
        "port": 2379,
        "attempted_credentials": [
            {
                "username": "reader",
                "password": "secret",
                "provided_credentials_ok": verdict,
                "credential_capabilities": {
                    "key_count": count,
                    "key_count_error": "HTTP 503" if count is None else None,
                },
            }
        ],
    }
    line = etcd._format_credential_attempts_records(record, "txt")[0]
    painter = Painter()
    assert etcd._render_colored_etcd_line(painter, line)
    assert ("[+]" if verdict else "[-]", "bright_green" if verdict else "true_red") in painter.calls
    assert ("reader:secret", "true_red" if verdict else "white") in painter.calls
    if count_color:
        assert any(
            color == count_color and (str(count) if count is not None else "unknown") in text
            for text, color in painter.calls
        )
    assert etcd._render_colored_etcd_line(Console(no_color=True), line)
    plain = capsys.readouterr().out
    assert "reader:secret" in plain and "\x1b" not in plain
    serialized = etcd._format_record(record, "json")
    assert "\x1b" not in serialized and json.loads(serialized) == record


@pytest.mark.parametrize("discover", [False, True])
def test_paged_range_accepts_protobuf_omitted_empty_value(monkeypatch: pytest.MonkeyPatch, discover: bool) -> None:
    monkeypatch.setattr(
        etcd, "_http_json_request", lambda *_args, **_kwargs: (200, '{"kvs":[{"key":"L2tleQ=="}],"more":false}')
    )
    entries, error = etcd._stream_dump_v3_all(
        "127.0.0.1",
        2379,
        1,
        batch=2,
        delay_ms=0,
        discovery_budget=etcd._EtcdDiscoveryBudget(time.monotonic() + 10, 10000) if discover else None,
    )
    assert error is None
    assert entries is not None and len(entries) == 1
    assert entries[0]["value"] == ""


@pytest.mark.parametrize(
    "body",
    [
        "{}",
        '{"kvs":"bad"}',
        '{"kvs":[null]}',
        '{"kvs":[{"key":"!!L2tleQ==","value":"eA=="}]}',
        '{"kvs":[{"key":"L2tleQ==","value":"!!"}]}',
    ],
)
@pytest.mark.parametrize("discover", [False, True])
def test_paged_malformed_range_is_not_empty_complete(
    monkeypatch: pytest.MonkeyPatch, body: str, discover: bool
) -> None:
    monkeypatch.setattr(etcd, "_http_json_request", lambda *_args, **_kwargs: (200, body))
    entries, error = etcd._stream_dump_v3_all(
        "127.0.0.1",
        2379,
        1,
        batch=2,
        delay_ms=0,
        discovery_budget=etcd._EtcdDiscoveryBudget(time.monotonic() + 10, 10000) if discover else None,
    )
    assert not entries
    assert error


def test_paged_range_retains_completed_value_before_invalid_row(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        etcd, "_http_json_request", lambda *_args, **_kwargs: (200, '{"kvs":[{"key":"L2tleQ==","value":"eA=="},null]}')
    )
    entries, error = etcd._stream_dump_v3_all("127.0.0.1", 2379, 1, batch=2, delay_ms=0)
    assert entries == [{"key": "/key", "value": "x", "error": None}]
    assert error == "/v3/kv/range returned invalid key-value entry"
