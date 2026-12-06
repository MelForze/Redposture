"""Management ACL denial is neither a transport error nor a bad password."""

from __future__ import annotations

import pytest

from scripts import verify_postrun as postrun


@pytest.mark.parametrize("fault", [None, "accepted", "rejected", "timeout", "generic401", "enumeration"])
def test_amqp_only_account_keeps_native_management_denial(monkeypatch, fault):
    record = {
        "detection_status": "confirmed",
        "auth_required": True,
        "credential_username": "orders_api",
        "port": 15672,
        "api_endpoint": "http://localhost:15672",
        "provided_credentials_ok": None,
        "credential_state": "denied",
        "credential_http_status": 401,
        "credential_error": 'whoami HTTP 401; {"error":"not_authorised","reason":"Not management user"}',
    }
    if fault == "accepted":
        record["provided_credentials_ok"] = True
    elif fault == "rejected":
        record["credential_state"] = "rejected"
    elif fault == "timeout":
        record["credential_http_status"] = None
    elif fault == "generic401":
        record["credential_error"] = "proxy: unauthorized"
    elif fault == "enumeration":
        record["enumeration"] = {}
    monkeypatch.setattr(postrun, "_iter_audit_records_for_row", lambda _row: iter([record]))
    rows = [{"label": "rabbitmq_amqp_only", "exit_code": "0"}]
    if fault is not None:
        with pytest.raises(SystemExit, match="RabbitMQ contract"):
            postrun._validate_rabbitmq_contracts(rows)
    else:
        postrun._validate_rabbitmq_contracts(rows)
