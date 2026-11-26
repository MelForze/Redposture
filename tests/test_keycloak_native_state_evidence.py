"""Native Keycloak access evidence must be complete and bounded lists explicit."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.console import Console
from redposture_core.modules.keycloak import actions, render


def response(value: Any, status: int = 200, **kwargs: Any) -> HttpResponse:
    return HttpResponse(status, json.dumps(value).encode(), {}, **kwargs)


def collect(
    monkeypatch: Any,
    *,
    detail: HttpResponse | None = None,
    clients: HttpResponse | None = None,
    limit: Any = True,
    prior: dict[str, Any] | None = None,
    realms: list[str] | None = None,
    debug: list[str] | None = None,
) -> dict[str, Any]:
    names = realms if realms is not None else ["qa"]

    def get(_client: Any, url: str, _token: Any) -> HttpResponse:
        if url.endswith("/admin/realms"):
            return response([{"realm": name} for name in names])
        if "/clients?" in url:
            return clients if clients is not None else response([])
        return detail if detail is not None else response({"realm": url.rsplit("/", 1)[1]})

    monkeypatch.setattr(actions, "_client", lambda _ctx: object())
    monkeypatch.setattr(actions, "_get", get)
    ctx = SimpleNamespace(
        args=SimpleNamespace(show_realms=True, show_clients=limit, realm=["qa"], _keycloak_token="actor"),
        target=SimpleNamespace(path=""),
        debug_emit=None if debug is None else debug.append,
    )
    return actions.data_record(ctx, {"api_endpoint": "http://qa.invalid", **(prior or {})})


@pytest.mark.parametrize("status", [401, 403])
@pytest.mark.parametrize("fault", ["complete", "truncated", "error"])
@pytest.mark.parametrize("source", ["clients", "settings"])
def test_incomplete_denial_cannot_prove_access_false(monkeypatch: Any, status: int, fault: str, source: str) -> None:
    debug: list[str] = []
    reply = response(
        {"error": "denied", "detail": "full native reason " + "x" * 250},
        status,
        truncated=fault == "truncated",
        error="connection reset" if fault == "error" else None,
    )
    record = collect(monkeypatch, **{("clients" if source == "clients" else "detail"): reply}, debug=debug)
    key = "clients_access" if source == "clients" else "realm_settings_access"
    assert record[key]["qa"] == ("denied" if fault == "complete" else "unknown")
    details = record["clients_error_details" if source == "clients" else "realm_settings_errors"]["qa"]
    assert "full native reason " + "x" * 250 in details
    assert any(details in line for line in debug)
    if fault == "truncated":
        assert "truncated" in details
    if fault == "error":
        assert "connection reset" in details


@pytest.mark.parametrize("status", [200, 401, 403])
@pytest.mark.parametrize("fault", ["complete", "truncated", "error"])
def test_detect_does_not_infer_auth_from_incomplete_admin_response(monkeypatch: Any, status: int, fault: str) -> None:
    base = "http://qa.invalid:8080"
    issuer = base + "/realms/qa"

    def get(_client: Any, url: str) -> HttpResponse:
        if url.endswith("/admin/serverinfo"):
            return response(
                {"systemInfo": {"version": "26.6.3"}},
                status,
                truncated=fault == "truncated",
                error="reset" if fault == "error" else None,
            )
        if url.endswith("/.well-known/openid-configuration"):
            return response(
                {
                    "issuer": issuer,
                    "jwks_uri": issuer + "/protocol/openid-connect/certs",
                    "token_endpoint": issuer + "/protocol/openid-connect/token",
                    "authorization_endpoint": issuer + "/protocol/openid-connect/auth",
                }
            )
        if url.endswith("/certs"):
            return response({"keys": []})
        return response(
            {
                "realm": "qa",
                "public_key": "a" * 40,
                "token-service": issuer + "/protocol/openid-connect",
                "account-service": issuer + "/account",
            }
        )

    monkeypatch.setattr(actions, "_client", lambda _ctx: object())
    monkeypatch.setattr(actions, "_get", get)
    ctx = SimpleNamespace(
        host="qa.invalid", port=8080, target=SimpleNamespace(path="", scheme="http"), args=SimpleNamespace(realm=["qa"])
    )
    record = actions.detect_record(ctx)
    expected = None if fault != "complete" else status != 200
    assert record["is_keycloak"] is True and record["auth_required"] is expected
    assert record["status"] == ("detected" if expected is None else "auth_required" if expected else "open_no_auth")
    assert record["request_scopes"]["serverinfo"]["access"] is (None if expected is None else not expected)


@pytest.mark.parametrize("size,limit,truncated", [(0, 2, False), (1, 2, False), (2, 2, True), (100, 100, True)])
def test_client_limit_is_not_an_exact_complete_count(monkeypatch: Any, size: int, limit: int, truncated: bool) -> None:
    record = collect(monkeypatch, clients=response([{"clientId": f"c{i}"} for i in range(size)]), limit=limit)
    assert record["visible_clients"] == sorted(f"qa/c{i}" for i in range(size))
    assert record["clients_truncated"] is truncated
    lines = "\n".join(render._format_inventory_records(record, "txt"))
    assert f"(clients:{size}{'+' if truncated else ''})" in lines
    assert ("Clients coverage:partial" in lines) is truncated


def test_realm_limit_is_visible_and_settings_remain_bounded(monkeypatch: Any) -> None:
    record = collect(monkeypatch, realms=[f"r{i:04d}" for i in range(1001)], limit=False)
    assert len(record["visible_realms"]) == len(record["realm_settings"]) == 1000
    lines = "\n".join(render._format_inventory_records(record, "txt"))
    assert "(realms:1000+)" in lines and "Realms coverage:partial" in lines


@pytest.mark.parametrize("fault", ["truncated", "error", "denied"])
def test_late_page_fault_retains_completed_rows_and_separate_latest_scope(monkeypatch: Any, fault: str) -> None:
    replies = iter(
        [
            response([{"clientId": f"c{i:03d}"} for i in range(100)]),
            response(
                {"error": "denied", "detail": "upstream " + "x" * 300},
                403,
                truncated=fault == "truncated",
                error="reset" if fault == "error" else None,
            ),
        ]
    )
    monkeypatch.setattr(actions, "_client", lambda _ctx: object())
    monkeypatch.setattr(actions, "_get", lambda *_args: next(replies))
    ctx = SimpleNamespace(
        args=SimpleNamespace(show_realms=False, show_clients=True, realm=["qa"], _keycloak_token="actor"),
        target=SimpleNamespace(path=""),
    )
    prior = {"api_endpoint": "http://qa.invalid", "provided_credentials_ok": True, "credential_state": "valid"}
    record = actions.data_record(ctx, prior)
    assert record["provided_credentials_ok"] is True and record["credential_state"] == "valid"
    assert record["visible_clients"] == [f"qa/c{i:03d}" for i in range(100)]
    assert record["clients_partial"] is True and record["clients_truncated"] is False
    assert record["clients_latest_access"] == {"qa": "denied" if fault == "denied" else "unknown"}
    assert "upstream " + "x" * 300 in record["clients_error_details"]["qa"]
    assert "(clients:100+)" in "\n".join(render._format_inventory_records(record, "txt"))


def test_known_rows_clipped_across_realms_are_explicitly_truncated(monkeypatch: Any) -> None:
    monkeypatch.setattr(actions, "_client", lambda _ctx: object())
    calls: list[str] = []

    def get(_client: Any, url: str, _token: Any) -> HttpResponse:
        calls.append(url)
        return response([{"clientId": "one"}])

    monkeypatch.setattr(actions, "_get", get)
    ctx = SimpleNamespace(
        args=SimpleNamespace(show_realms=False, show_clients=2, realm=["a", "b", "c"], _keycloak_token="actor"),
        target=SimpleNamespace(path=""),
    )
    record = actions.data_record(ctx, {"api_endpoint": "http://qa.invalid"})
    assert record["visible_clients"] == ["a/one", "b/one"] and len(calls) == 3
    assert record["clients_truncated"] is True and record["clients_partial"] is False
    assert "(clients:2+)" in "\n".join(render._format_inventory_records(record, "txt"))


def test_requested_inventory_does_not_retain_prior_actor_or_failure_fields(monkeypatch: Any) -> None:
    stale = {
        "visible_clients": ["other/private"],
        "client_settings": [{"realm": "other", "client_id": "private"}],
        "clients_access": {"old": "denied"},
        "clients_errors": {"old": "old failure"},
        "clients_error_details": {"old": "old detail"},
        "realms_partial": True,
        "realms_error": "old failure",
        "realms_observation_phase": "auth",
        "realm_settings_access": {"old": "denied"},
        "realm_settings_errors": {"old": "old detail"},
    }
    record = collect(monkeypatch, prior=stale, clients=response({"error": "denied"}, 403))
    assert "visible_clients" not in record and "client_settings" not in record
    assert record["clients_access"] == {"qa": "denied"}
    assert "old" not in record["clients_errors"] and "old" not in record["clients_error_details"]
    assert not record.get("realms_partial") and not record.get("realms_error")
    assert record["realms_observation_phase"] == "data"
    assert not record.get("realm_settings_access") and not record.get("realm_settings_errors")


@pytest.mark.parametrize("count,color", [("0", "bright_green"), ("0+", "orange"), ("2+", "true_red")])
def test_count_palette_and_plain_saved_text(monkeypatch: Any, capsys: Any, count: str, color: str) -> None:
    styles: list[tuple[str, str]] = []
    console = Console(no_color=True)

    def paint(text: str, style: str, _stream: Any) -> str:
        styles.append((text, style))
        return text

    monkeypatch.setattr(console, "_paint", paint)
    line = f"KEYCLOAK\tqa.invalid\t8080\t [*] Clients Enumeration (clients:{count})"
    assert render._render_colored_keycloak_line(console, line)
    assert (f"clients:{count}", color) in styles
    assert "\x1b" not in line + capsys.readouterr().out
