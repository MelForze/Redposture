"""Only opaque MinIO ListUsers ciphertext is volatile, not its verdict/cause."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest

from scripts.verify_postrun import _normalize_for_golden


def record(cipher: str, layout: str = "root", *, module: str = "minio") -> dict[str, Any]:
    evidence = {
        "list_users": "unknown",
        "diagnostics": {
            "list_users": {
                "http_status": 200,
                "truncated": False,
                "reason": "Unsupported JSON; encrypted MinIO list-users response is not decoded",
                "body_base64": cipher,
            }
        },
    }
    out: dict[str, Any] = {"module": module, "service": module, "is_minio": True, "status": "detected"}
    if layout == "root":
        out["admin_evidence"] = evidence
    elif layout == "capability":
        out["credential_capabilities"] = {"admin_evidence": evidence}
    elif layout == "attempted":
        out["attempted_credentials"] = [{"username": "reader", "credential_capabilities": {"admin_evidence": evidence}}]
    elif layout == "credentials":
        out["credential_attempts"] = [{"username": "reader", "admin_evidence": evidence}]
    else:
        raise AssertionError(layout)
    return out


@pytest.mark.parametrize("layout", ["root", "capability", "attempted", "credentials"])
def test_minio_list_users_cipher_is_volatile_only_in_owned_diagnostic_context(layout):
    first, second = record("first-random-cipher", layout), record("second-random-cipher", layout)
    original = copy.deepcopy(first)
    assert _normalize_for_golden(first) == _normalize_for_golden(second)
    assert first == original  # QA cannot mutate the saved runtime record.


@pytest.mark.parametrize("location", ["other_module", "user_payload", "account_info"])
def test_other_opaque_payloads_are_preserved(location):
    a, b = record("first"), record("second")
    if location == "other_module":
        a["module"] = b["module"] = "rabbitmq"
    elif location == "user_payload":
        for value in (a, b):
            value["source_payload"] = {"admin_evidence": value.pop("admin_evidence")}
    else:
        for value in (a, b):
            diagnostic = value["admin_evidence"]["diagnostics"]
            diagnostic["accountinfo"] = diagnostic.pop("list_users")
    assert _normalize_for_golden(a) != _normalize_for_golden(b)


@pytest.mark.parametrize(
    "field,value", [("http_status", 503), ("truncated", True), ("reason", "different complete cause")]
)
def test_minio_admin_state_and_full_reason_are_never_normalized_away(field, value):
    a, b = record("same-cipher"), record("same-cipher")
    b["admin_evidence"]["diagnostics"]["list_users"][field] = value
    assert _normalize_for_golden(a) != _normalize_for_golden(b)


@pytest.mark.parametrize("actor", [False, True])
def test_minio_unverified_reason_only_normalizes_s3_request_identifiers(actor):
    a, b = record("same-cipher"), record("same-cipher")
    for payload, request_id in [(a, "18E968DD37396B85"), (b, "18E968DD37396B86")]:
        cause = (
            "MinIO credential verification verification_unavailable: InvalidTokenId; "
            "<Error><Code>InvalidTokenId</Code><Message>Complete invalid session cause</Message>"
            f"<RequestId>{request_id}</RequestId></Error>"
        )
        cause += "; JSONbody=" + json.dumps(
            json.dumps({"RequestId": request_id, "Message": "Complete invalid session cause"})
        )
        target = payload
        if actor:
            target = {"username": "reader"}
            payload["attempted_credentials"] = [target]
        target["credential_state"] = "verification_unavailable"
        target["credential_verification_reason"] = cause
    original = copy.deepcopy(a)
    assert _normalize_for_golden(a) == _normalize_for_golden(b)
    assert a == original
    changed = copy.deepcopy(b)
    target = changed["attempted_credentials"][0] if actor else changed
    target["credential_verification_reason"] = target["credential_verification_reason"].replace(
        "Complete invalid session cause", "Different meaningful server error"
    )
    assert _normalize_for_golden(a) != _normalize_for_golden(changed)


def test_minio_user_payload_request_ids_remain_strict():
    a, b = record("same-cipher"), record("same-cipher")
    for payload, request_id in [(a, "18E968DD37396B85"), (b, "18E968DD37396B86")]:
        payload["source_payload"] = {
            "credential_state": "verification_unavailable",
            "credential_verification_reason": f"MinIO credential verification <RequestId>{request_id}</RequestId>",
        }
    assert _normalize_for_golden(a) != _normalize_for_golden(b)
