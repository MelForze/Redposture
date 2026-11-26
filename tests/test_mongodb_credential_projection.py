"""Public typed attempts preserve inconclusive versus rejected Mongo credentials."""

from __future__ import annotations

import json
from typing import Any

import pytest
from pymongo.errors import OperationFailure

from redposture_core.audit_models import AuditRecord
from redposture_core.modules.mongodb import actions, render
from redposture_core.stage_runtime import render_record_with_module
from tests.test_mongodb_metadata_auth_route import HELLO, run

DETAIL = "controlled Mongo projection reason " + "full-detail-" * 24 + "END-OF-REASON"


def _produce(monkeypatch: pytest.MonkeyPatch, route: str, mode: str, *, mixed: bool = False, default: bool = False):
    opened: list[str] = []
    peers: list[Any] = []
    requests: list[tuple[str, str]] = []

    class Client:
        client: Any

        def __init__(self, user: str):
            self.client = self
            self.user = user
            self.closes = 0
            peers.append(self)

        def hello(self):
            requests.append((self.user, "hello"))
            return dict(HELLO)

        def run_command(self, database, command):
            assert database == "admin" and command == {"connectionStatus": 1}
            requests.append((self.user, "connectionStatus"))
            if self.user == "uncertain" and mode == "code13":
                raise OperationFailure(DETAIL, 13)
            users = [] if self.user == "uncertain" and mode == "unconfirmed" else [{"user": self.user, "db": "admin"}]
            return {"authInfo": {"authenticatedUsers": users}}

        def server_info(self):
            requests.append((self.user, "server_info"))
            return {"version": "7.0.43"}

        def list_database_names(self):
            requests.append((self.user, "list_database_names"))
            return ["app"]

        def list_collection_names(self, database):
            assert database == "app"
            requests.append((self.user, "list_collection_names"))
            return ["events"]

        def close(self):
            self.closes += 1

    def open_client(*_args, **options):
        user = options["username"]
        opened.append(user)
        if user == "uncertain" and mode == "timeout":
            raise TimeoutError(DETAIL)
        if user == "uncertain" and mode == "code18":
            raise OperationFailure(DETAIL, 18)
        if user == "uncertain" and mode in {"contrary13", "contrary50"}:
            raise OperationFailure(
                "authentication failed text without code18: " + DETAIL, 13 if mode == "contrary13" else 50
            )
        return Client(user)

    def forbidden(*_args, **_options):
        raise AssertionError("the other SDK/native route must not be opened")

    monkeypatch.setattr(actions, "_open_metadata_client", open_client if route == "metadata" else forbidden)
    monkeypatch.setattr(actions, "_open_client", open_client if route == "sdk" else forbidden)
    candidates = ([{"username": "accepted", "password": "good", "default": False}] if mixed else []) + [
        {"username": "uncertain", "password": "secret", "default": default}
    ]
    record = run(credential_candidates=candidates, show_databases=route == "sdk")
    assert opened == (["accepted", "uncertain"] if mixed else ["uncertain"])
    assert all(peer.closes == 1 for peer in peers)
    for user in opened:
        expected = 0 if user == "uncertain" and mode in {"timeout", "code18", "contrary13", "contrary50"} else 1
        assert requests.count((user, "hello")) == requests.count((user, "connectionStatus")) == expected
    return record


def _outputs(record):
    model = AuditRecord.from_mapping(record, module="mongodb", service="mongodb")
    text = "\n".join(render_record_with_module(render, model, "txt"))
    encoded = actions._format_record(model.to_dict(), "json")
    assert "\x1b" not in text + encoded and "object at" not in text + encoded
    return text, json.loads(encoded)


@pytest.mark.parametrize("route", ["sdk", "metadata"])
@pytest.mark.parametrize("mode", ["code13", "timeout", "unconfirmed"])
def test_inconclusive_mongodb_attempt_stays_unknown_in_public_json_and_txt(monkeypatch, route, mode):
    record = _produce(monkeypatch, route, mode)
    text, saved = _outputs(record)
    attempt = saved["credential_attempts"][0]
    expected_reason = {
        "unconfirmed": "MongoDB did not confirm the authenticated identity",
        "code13": "authorization denied",
    }.get(mode, DETAIL)
    assert attempt["error"] == expected_reason
    assert attempt["ok"] is None, saved
    assert "[-] uncertain:secret" not in text and "[+] uncertain:secret" not in text
    assert "inconclusive" in text or "unverified" in text, text


@pytest.mark.parametrize("route", ["sdk", "metadata"])
@pytest.mark.parametrize("mode", ["code13", "timeout", "unconfirmed"])
def test_mixed_history_does_not_project_unknown_attempt_as_rejected(monkeypatch, route, mode):
    text, saved = _outputs(_produce(monkeypatch, route, mode, mixed=True))
    assert saved["credential_attempts"][0]["ok"] is True
    assert "[+] accepted:good" in text
    assert "[-] uncertain:secret" not in text and "[+] uncertain:secret" not in text
    assert "inconclusive" in text, text
    assert saved["credential_attempts"][1]["ok"] is None, saved
    assert saved["effective_username"] == "accepted"
    assert saved["credential_attempts"][0]["credential_capabilities"]["database_count"] == 1
    assert saved["credential_attempts"][0]["credential_capabilities"]["collection_count"] == 1


@pytest.mark.parametrize("route", ["sdk", "metadata"])
def test_real_authentication_rejection_stays_false_after_typed_projection(monkeypatch, route):
    text, saved = _outputs(_produce(monkeypatch, route, "code18"))
    assert saved["credential_attempts"][0]["ok"] is False
    assert saved["credential_attempts"][0]["error"] == "authentication failed"
    assert "[-] uncertain:secret" in text and "inconclusive" not in text


def test_legacy_raw_false_unverified_is_still_inconclusive():
    record = {
        "credential_attempts": [
            {"username": "legacy", "password": "secret", "ok": False, "credential_state": "unverified"}
        ]
    }
    text = "\n".join(actions._format_credential_attempts_records(record, "txt"))
    assert "inconclusive" in text and "[-] legacy:secret" not in text


@pytest.mark.parametrize("route", ["sdk", "metadata"])
def test_single_default_unverified_attempt_does_not_emit_a_rejection(monkeypatch, route):
    record = _produce(monkeypatch, route, "code13", default=True)
    assert record["credential_state"] is None
    text, saved = _outputs(record)
    assert "[-] uncertain:secret" not in text and "[+] uncertain:secret" not in text, text
    assert "inconclusive" in text, text
    assert saved["credential_attempts"][0]["ok"] is None


@pytest.mark.parametrize("route", ["sdk", "metadata"])
@pytest.mark.parametrize("mode", ["contrary13", "contrary50"])
def test_structured_non_authentication_code_overrides_misleading_auth_failure_text(monkeypatch, route, mode):
    text, saved = _outputs(_produce(monkeypatch, route, mode))
    assert saved["credential_attempts"][0]["ok"] is None, saved
    assert "[-] uncertain:secret" not in text and "[+] uncertain:secret" not in text, text
    assert "inconclusive" in text
    assert saved["credential_attempts"][0]["error"] == (
        "authorization denied" if mode == "contrary13" else "authentication failed"
    )
