"""Typed Qdrant catalogues and credential verdicts have independent proofs."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.modules.qdrant import actions

ROOT = {"title": "Qdrant - Vector Search Engine", "version": "1.15.5"}


def _audit(
    monkeypatch: Any,
    payload: Any,
    status: int = 200,
    error: str | None = None,
    mode: str = "native",
    anonymous_access: bool | None = False,
    prior: dict[str, Any] | None = None,
    debug: list[str] | None = None,
) -> dict[str, Any]:
    monkeypatch.setattr(actions, "_qdrant_get_root_info", lambda *a, **k: (200, ROOT, None))
    monkeypatch.setattr(actions, "_qdrant_logger_endpoint_probe", lambda *a, **k: {"reachable": False})

    def collections(*a: Any, **kwargs: Any) -> tuple[Any, ...]:
        return (status, payload, error) if kwargs.get("headers") else (401, "API key required", None)

    monkeypatch.setattr(actions, "_qdrant_get_collections", collections)
    if mode == "legacy":
        return actions._call_audit_qdrant_host_with_stage_debug(
            "localhost",
            6333,
            1,
            0,
            api_key="candidate",
            show_collections=False,
            dump_requested=False,
            collection_name=None,
            ssrf_urls=None,
            run_deep_checks=False,
            debug=True,
            debug_emit=None if debug is None else debug.append,
        )
    state = actions.QdrantLifecycleState()
    ctx = SimpleNamespace(
        host="localhost",
        port=6333,
        args=SimpleNamespace(timeout=1),
        credential=SimpleNamespace(token="candidate"),
        lifecycle_state=state,
        debug_emit=None if debug is None else debug.append,
    )
    try:
        record = {"status": "auth_required", "anonymous_access": anonymous_access, **(prior or {})}
        return actions.authenticate_qdrant(ctx, record, {})
    finally:
        state.close()


@pytest.mark.parametrize("mode", ["parser", "native", "legacy"])
@pytest.mark.parametrize(
    "payload",
    [
        {"result": {"collections": [None]}},
        {"result": {"collections": [{}]}},
        {"result": {"collections": [{"name": 1}]}},
        {"result": {"collections": [{"name": ""}]}},
        {"result": {"collections": [{"name": "qa"}, False]}},
        {"status": {"error": "catalogue unavailable"}, "result": {"collections": []}},
    ],
)
def test_qdrant_malformed_catalogue_cannot_supply_zero_or_key_proof(monkeypatch: Any, mode: str, payload: Any) -> None:
    if mode == "parser":
        assert actions._qdrant_collections_from_payload(payload) is None
        return
    record = _audit(monkeypatch, payload, mode=mode)
    assert record["provided_credentials_ok"] is None and record["credential_state"] == "unverified"
    assert record["api_key_access"] is None and record.get("collections_count") is None
    assert record.get("collections") is None


@pytest.mark.parametrize("names", [[], ["qa", "qa", "next"], [" qa padded ", "данные"]])
def test_qdrant_complete_catalogue_preserves_exact_names(names: list[str]) -> None:
    payload = {"status": "ok", "result": {"collections": [{"name": name} for name in names]}}
    assert actions._qdrant_collections_from_payload(payload) == list(dict.fromkeys(names))


@pytest.mark.parametrize("mode", ["native", "legacy"])
@pytest.mark.parametrize(
    "payload,expected",
    [
        ("Invalid API key or JWT", False),
        ("Proxy denied access; example text: Invalid API key or JWT", None),
        ({"status": {"error": "upstream unavailable, not an Invalid API key or JWT decision"}}, None),
    ],
)
def test_qdrant_key_rejection_requires_exact_product_error(
    monkeypatch: Any, mode: str, payload: Any, expected: bool | None
) -> None:
    record = _audit(monkeypatch, payload, status=401, mode=mode)
    assert record["provided_credentials_ok"] is expected
    assert record["credential_state"] == ("invalid" if expected is False else "unverified")


@pytest.mark.parametrize("mode", ["native", "legacy"])
@pytest.mark.parametrize("status", [0, 429, 503])
def test_qdrant_native_unknown_has_full_json_and_debug_reason(monkeypatch: Any, mode: str, status: int) -> None:
    detail = "qdrant-verifier-cause-" + "x" * 600
    debug: list[str] = []
    record = _audit(
        monkeypatch,
        {"status": {"error": detail}},
        status,
        error=detail if status == 0 else None,
        mode=mode,
        debug=debug,
    )
    assert record["provided_credentials_ok"] is None and record["api_key_access"] is None
    assert detail in record["credential_verification_reason"]
    assert f"status={status}" in record["credential_verification_reason"]
    assert any(detail in line for line in debug)
    assert "\x1b" not in json.dumps(record)


@pytest.mark.parametrize("names,source", [(["public"], "anonymous"), (["private"], "api_key"), ([], "api_key")])
def test_qdrant_new_key_catalogue_does_not_inherit_anonymous_source(
    monkeypatch: Any, names: list[str], source: str
) -> None:
    prior = {
        "status": "open_no_auth",
        "collections": ["public"],
        "collections_count": 1,
        "collections_source": "anonymous",
    }
    record = _audit(
        monkeypatch, {"result": {"collections": [{"name": n} for n in names]}}, anonymous_access=True, prior=prior
    )
    assert record["provided_credentials_ok"] is None and record["credential_state"] == "unverified"
    assert record["collections"] == names and record["collections_count"] == len(names)
    assert record["collections_source"] == source


@pytest.mark.parametrize(
    "status,verdict,anonymous,marker,label",
    [
        ("open_auth", None, None, "[*]", "API key unverified"),
        ("open_no_auth", None, True, "[*]", "API key unverified"),
        ("auth_required", False, False, "[-]", "API key rejected"),
        ("auth_required", None, False, "[*]", "API key unverified"),
        ("open_auth", True, False, "[+]", "API key accepted"),
    ],
)
def test_qdrant_key_output_uses_actual_verdict_not_service_status(
    status: str, verdict: bool | None, anonymous: bool | None, marker: str, label: str
) -> None:
    record = {
        "host": "localhost",
        "port": 6333,
        "status": status,
        "provided_credentials_ok": verdict,
        "anonymous_access": anonymous,
        "api_key_provided": True,
        "collections_count": 0,
    }
    line = actions._format_record(record, "txt")
    assert f"{marker} {label}" in line and "\x1b" not in line
    if verdict is not True:
        assert "API key accepted" not in line and "[+]" not in line


@pytest.mark.parametrize("verdict,expected_color", [(True, "true_red"), (False, "white"), (None, "orange")])
def test_qdrant_actual_key_verdict_palette_and_plain_output(
    verdict: bool | None, expected_color: str, capsys: pytest.CaptureFixture[str]
) -> None:
    from redposture_core.console import Console

    class Painter:
        def __init__(self) -> None:
            self.calls: list[tuple[str, str]] = []

        def _paint(self, text: str, color: str, _stream: Any) -> str:
            self.calls.append((text, color))
            return text

        def plain(self, _line: str) -> None:
            pass

    record = {
        "host": "localhost",
        "port": 6333,
        "status": "open_auth",
        "api_key_provided": True,
        "provided_credentials_ok": verdict,
        "collections_count": 0,
    }
    line = actions._format_record(record, "txt")
    painter = Painter()
    assert actions._render_colored_qdrant_line(painter, line)
    label = "API key accepted" if verdict is True else "API key rejected" if verdict is False else "API key unverified"
    assert any(label in text and color == expected_color for text, color in painter.calls)
    marker = "[+]" if verdict is True else "[-]" if verdict is False else "[*]"
    if verdict is not None:
        assert any(
            marker in text and color == ("bright_green" if verdict else "true_red") for text, color in painter.calls
        )
    assert actions._render_colored_qdrant_line(Console(no_color=True), line)
    assert "\x1b" not in capsys.readouterr().out + line + actions._format_record(record, "json")


def test_qdrant_unconfirmed_service_does_not_render_a_credential_attempt() -> None:
    record = {
        "host": "localhost",
        "port": 6333,
        "status": "fail",
        "is_qdrant": False,
        "api_key_provided": True,
        "provided_credentials_ok": None,
        "error": "connection refused",
    }
    line = actions._format_record(record, "txt")
    assert "connection failed" in line and "connection refused" in line
    assert "API key" not in line and "[+]" not in line


def test_qdrant_readable_key_request_without_anonymous_control_is_unknown_auth(monkeypatch: Any) -> None:
    record = _audit(monkeypatch, {"result": {"collections": [{"name": "observed"}]}}, anonymous_access=None)
    assert record["provided_credentials_ok"] is None and record["api_key_access"] is None
    assert record["status"] == "unknown_auth"
    assert record["collections"] == ["observed"] and record["collections_source"] == "api_key"
