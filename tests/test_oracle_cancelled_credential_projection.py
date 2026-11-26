"""Cancellation must not become a rejected pair after typed output projection."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.modules.oracle import actions, render
from redposture_core.modules.oracle.stage import run_oracle_stage
from redposture_core.scheduler import NestedSchedulerCancelled
from redposture_core.stage_runtime import render_record_with_module
from tests.test_oracle_authenticated_handoff import Client, setup
from tests.test_stage_oracle import _args

REASON = "controlled cancellation before credential verdict: " + "unabridged-detail-" * 32 + "END-OF-REASON"


def _cancelled_record(selected: Any, attempts: list[dict[str, Any]], reason: str) -> dict[str, Any]:
    return actions._cancelled_oracle_record(
        actions._base_record("qa.invalid", 1521, service="FREEPDB1", sid=None, protocol="tcp"),
        reason,
        "auth",
        selected=selected,
        credential_candidates=[{"username": "system", "password": "oracle", "source": "provided"}],
        credential_attempts=attempts,
        listener_reachable=True,
        selected_protocol="tcp",
        selected_service="FREEPDB1",
        selected_sid=None,
        started=time.monotonic(),
    )


def _try_one() -> tuple[dict[str, Any] | None, list[dict[str, Any]], str | None]:
    return actions._try_credentials(
        "qa.invalid",
        1521,
        1.0,
        protocol="tcp",
        service="FREEPDB1",
        sid=None,
        wallet=None,
        ssl_server_dn=None,
        insecure=False,
        as_sysdba=False,
        credential_candidates=[{"username": "system", "password": "oracle", "source": "provided"}],
    )


def _typed_outputs(record: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    # Use the actual compatibility boundary and module render plan. A missing
    # private marker is not itself a failure: only the resulting verdict/text
    # or lost reason is asserted below.
    model = AuditRecord.from_mapping(record, module="oracle", service="oracle")
    lines = render_record_with_module(render, model, "txt")
    encoded = actions._format_record(model.to_dict(), "json")
    assert "\x1b" not in "\n".join(lines) + encoded
    assert "object at" not in encoded and "<function" not in encoded
    return "\n".join(lines), json.loads(encoded)


@pytest.mark.parametrize("phase", ["connect", "identity"])
def test_cancelled_login_does_not_become_rejected_after_typed_render(
    monkeypatch: pytest.MonkeyPatch, phase: str
) -> None:
    clients: list[Client] = []
    calls: list[dict[str, Any]] = []

    def open_client(*_args: Any, **options: Any) -> Client:
        calls.append(options)
        if phase == "connect":
            raise NestedSchedulerCancelled(REASON)
        peer = Client(username=options["username"], password=options["password"])

        def cancelled() -> None:
            raise NestedSchedulerCancelled(REASON)

        monkeypatch.setattr(peer, "current_context", cancelled)
        clients.append(peer)
        return peer

    monkeypatch.setattr(actions, "_open_client", open_client)
    selected, attempts, terminal = _try_one()
    assert terminal == "cancelled" and selected is None and len(calls) == len(attempts) == 1
    assert attempts[0]["ok"] is None and attempts[0]["credential_state"] == "unverified"
    record = _cancelled_record(selected, attempts, REASON)
    text, saved = _typed_outputs(record)
    assert saved["credential_attempts"][0]["error"] == REASON and saved["error"] == REASON
    assert saved["cancelled"] is True and saved["credential_verification_status"] == "stopped"
    assert "[-] system:oracle" not in text, text
    assert "[+] system:oracle" not in text, text
    assert "inconclusive" in text or "unverified" in text, text
    assert all(peer.closed and peer.closes == 1 for peer in clients)


def test_cancellation_after_identity_proof_keeps_accepted_verdict_and_full_reason(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    peer = Client(username="system", password="oracle")

    def cancelled_banner() -> None:
        raise NestedSchedulerCancelled(REASON)

    monkeypatch.setattr(peer, "server_banner", cancelled_banner)
    monkeypatch.setattr(actions, "_open_client", lambda *_args, **_kwargs: peer)
    selected, attempts, terminal = _try_one()
    assert terminal == "cancelled" and selected is attempts[0]
    assert attempts[0]["ok"] is True and attempts[0]["credential_state"] == "valid"
    text, saved = _typed_outputs(_cancelled_record(selected, attempts, REASON))
    assert saved["status"] == "valid_credentials" and saved["credential_attempts"][0]["ok"] is True
    assert saved["error"] == REASON
    assert saved["credential_attempts"][0]["credential_capabilities"]["implementation_probe_error"] == REASON
    assert "[+] system:oracle" in text and "[-] system:oracle" not in text, text
    assert peer.closed and peer.closes == 1


@pytest.mark.parametrize("output_format", ["txt", "json"])
def test_actual_mocked_cli_cancellation_does_not_claim_bad_credentials(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    output_format: str,
) -> None:
    clients, requests = setup(monkeypatch)

    def cancelled_context(self: Client) -> None:
        raise NestedSchedulerCancelled(REASON)

    monkeypatch.setattr(Client, "current_context", cancelled_context)
    output = tmp_path / ("cancelled." + output_format)
    args = _args(
        username="system",
        password="oracle",
        service="FREEPDB1",
        protocol="tcp",
        output=str(output),
        output_format=output_format,
        no_color=True,
        debug=True,
    )
    assert run_oracle_stage(args, object()) == 1
    saved_text = output.read_text()
    captured = capsys.readouterr()
    assert "\x1b" not in saved_text
    assert "object at" not in saved_text and "<function" not in saved_text
    if output_format == "txt":
        assert "[-] system:oracle" not in saved_text, saved_text
        assert "[+] system:oracle" not in saved_text, saved_text
        assert "inconclusive" in saved_text or "unverified" in saved_text, saved_text
        assert REASON in captured.out + captured.err
    else:
        records = [json.loads(line) for line in saved_text.splitlines() if line.strip()]
        record = next(row for row in records if row.get("cancelled"))
        assert record["credential_verification_status"] == "stopped"
        assert record["error"] == REASON
        assert record["credential_attempts"][0]["ok"] is None
        assert record["credential_attempts"][0]["error"] == REASON
        assert record["status"] != "invalid_credentials"
    assert len(clients) == len(requests) == 1
    assert all(peer.closed and peer.closes == 1 for peer in clients)


def test_confirmed_rejection_stays_rejected_after_typed_projection(monkeypatch: pytest.MonkeyPatch) -> None:
    def rejected(*_args: Any, **_kwargs: Any) -> None:
        raise actions.OracleAuthError("invalid credentials")

    monkeypatch.setattr(actions, "_open_client", rejected)
    selected, attempts, _terminal = _try_one()
    assert selected is None and attempts[0]["ok"] is False
    record = actions._base_record("qa.invalid", 1521, service="FREEPDB1", sid=None, protocol="tcp")
    record.update(is_oracle=True, status="invalid_credentials", auth_required=True, credential_attempts=attempts)
    text, saved = _typed_outputs(record)
    assert "[-] system:oracle" in text and "[+] system:oracle" not in text
    assert "inconclusive" not in text and saved["credential_attempts"][0]["ok"] is False
    assert saved["credential_attempts"][0]["error"] == "invalid credentials"


def test_raw_legacy_false_unverified_remains_inconclusive() -> None:
    record = {
        "host": "qa.invalid",
        "port": 1521,
        "credential_attempts": [
            {"username": "system", "password": "oracle", "ok": False, "credential_state": "unverified"}
        ],
    }
    text = "\n".join(actions._format_credential_attempts_records(record, "txt"))
    assert "inconclusive" in text and "[-] system:oracle" not in text and "[+] system:oracle" not in text
