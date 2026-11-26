"""MinIO full unknown diagnostics, conservative verdicts and actor isolation.

Controlled producers/carriers only: no live network, decryption or SDK.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

from redposture_core.clients.minio_api import MinioResponse, S3Error
from redposture_core.modules.minio import actions

ENCRYPTED_NATIVE_USERS = bytes.fromhex(
    "88f22cf34dbbc251be5b68ebcf3b407d7e68eeccd51b4d321b1e435611523662006d60a14dccba091a7232e75caeebd3b5b102ac0d0912b3ffc75a"
)
ACCOUNT = b'{"AccountName":"qa-key","Policy":{"Statement":[{"Action":["admin:*"]}]}}'
LONG_TRANSPORT = "gateway reset " + "x" * 700 + " TRANSPORT_TAIL\n\x1b[31m"
LONG_BODY = b"<html>gateway unavailable " + b"x" * 700 + b" BODY_TAIL</html>"


def context(*, debug=False, messages=None):
    return SimpleNamespace(
        args=SimpleNamespace(debug=debug),
        credential=SimpleNamespace(username="qa-key", password="qa-secret", source="provided"),
        lifecycle_state=None,
        debug_emit=(messages if messages is not None else []).append,
    )


class AdminClient:
    scheme, access_key, secret_key = "http", "qa-key", "qa-secret"

    def __init__(self, *, users, control=False, calls=None):
        self.users = users
        self.control = control
        self.calls = [] if calls is None else calls

    def get_service_root(self, *, signed=True):
        self.calls.append("root-control" if self.control else "root")
        if self.control:
            return MinioResponse(403, {}, b"", S3Error(403, "SignatureDoesNotMatch", ""))
        return MinioResponse(200, {}, b"<ListAllMyBucketsResult><Buckets/></ListAllMyBucketsResult>")

    def invalid_signature_client(self):
        return AdminClient(users=self.users, control=True, calls=self.calls)

    def account_info(self, *, signed=True):
        self.calls.append("accountinfo")
        return MinioResponse(200, {}, ACCOUNT)

    def list_users(self, *, signed=True):
        self.calls.append("list_users")
        return self.users

    def list_canned_policies(self, *, signed=True):
        self.calls.append("list_canned_policies")
        return MinioResponse(200, {}, b"{}")


def test_unknown_transport_debug_retains_full_tail_and_escapes_controls():
    class Client:
        access_key, secret_key = "qa-key", "qa-secret"

        def get_service_root(self, *, signed=True):
            return MinioResponse(0, {}, b"", transport_error=LONG_TRANSPORT)

    messages = []
    result = actions.verify_credential(Client(), debug_emit=messages.append)
    assert result.state == "transient_failure"
    assert "TRANSPORT_TAIL" in "\n".join(messages)
    assert all("\x1b" not in line and "\n" not in line for line in messages)


def test_unknown_api_debug_retains_full_body_tail():
    class Client:
        access_key, secret_key = "qa-key", "qa-secret"

        def get_service_root(self, *, signed=True):
            return MinioResponse(200, {"content-type": "text/html"}, LONG_BODY)

    messages = []
    result = actions.verify_credential(Client(), debug_emit=messages.append)
    assert result.state == "verification_unavailable"
    assert "BODY_TAIL" in "\n".join(messages)


def test_native_encrypted_admin_response_keeps_unknown_and_explains_format():
    client = AdminClient(users=MinioResponse(200, {}, ENCRYPTED_NATIVE_USERS))
    cap = actions.classify_admin_capability(client)
    assert cap.capability == "partial" and cap.evidence["list_users"] == "unknown"
    # Proposed addition inside existing dict[str, Any], not dataclass expansion.
    diagnostic = cap.evidence.get("diagnostics", {}).get("list_users", {})
    assert diagnostic.get("http_status") == 200
    reason = str(diagnostic.get("reason") or "").lower()
    assert "unsupported" in reason and "encrypt" in reason
    assert client.calls == ["accountinfo", "list_users", "list_canned_policies"]


def test_unknown_admin_transport_keeps_full_reason_without_denial():
    client = AdminClient(users=MinioResponse(0, {}, b"", transport_error=LONG_TRANSPORT))
    cap = actions.classify_admin_capability(client)
    assert cap.capability == "partial" and cap.evidence["list_users"] == "unknown"
    diagnostic = cap.evidence.get("diagnostics", {}).get("list_users", {})
    assert "TRANSPORT_TAIL" in json.dumps(diagnostic)
    assert "\x1b" not in json.dumps(diagnostic)
    assert client.calls == ["accountinfo", "list_users", "list_canned_policies"]


def test_public_unverified_pair_keeps_full_json_reason_without_debug(monkeypatch):
    calls, messages = [], []

    class Client:
        scheme, access_key, secret_key = "http", "qa-key", "qa-secret"

        def get_service_root(self, *, signed=True):
            calls.append("root")
            return MinioResponse(200, {}, LONG_BODY)

    monkeypatch.setattr(actions, "_client_for", lambda *_: Client())
    row = actions.auth_record(context(messages=messages), {"is_minio": True, "auth_required": True})
    assert row["provided_credentials_ok"] is None and row["credential_state"] == "verification_unavailable"
    assert "BODY_TAIL" in str(row.get("credential_verification_reason") or "")
    assert messages == [] and calls == ["root"]
    assert "\x1b" not in json.dumps(row)


def test_public_admin_unknown_reason_reaches_debug_and_json_preserving_identity(monkeypatch):
    messages = []
    client = AdminClient(users=MinioResponse(200, {}, ENCRYPTED_NATIVE_USERS))
    monkeypatch.setattr(actions, "_client_for", lambda *_: client)
    row = actions.auth_record(context(debug=True, messages=messages), {"is_minio": True, "auth_required": True})
    assert row["provided_credentials_ok"] is True and row["admin_capability"] == "partial"
    diagnostic = row["admin_evidence"].get("diagnostics", {}).get("list_users", {})
    assert "encrypt" in str(diagnostic.get("reason") or "").lower()
    assert any("list_users" in line and "encrypt" in line.lower() for line in messages)
    assert client.calls == ["root", "root-control", "accountinfo", "list_users", "list_canned_policies"]


def test_completed_typed_admin_reads_keep_confirmed_without_unknown_diagnostics():
    client = AdminClient(users=MinioResponse(200, {}, b"{}"))
    cap = actions.classify_admin_capability(client)
    assert cap.capability == "confirmed"
    assert cap.evidence.get("diagnostics", {}) == {}
    assert client.calls == ["accountinfo", "list_users", "list_canned_policies"]


def test_caught_admin_exception_retains_full_reason_and_verified_pair(monkeypatch):
    messages = []

    class Client(AdminClient):
        def account_info(self, *, signed=True):
            self.calls.append("accountinfo")
            raise TimeoutError(LONG_TRANSPORT)

    client = Client(users=MinioResponse(200, {}, b"{}"))
    monkeypatch.setattr(actions, "_client_for", lambda *_: client)
    row = actions.auth_record(context(debug=True, messages=messages), {"is_minio": True, "auth_required": True})
    assert row["provided_credentials_ok"] is True and row["admin_capability"] == "unknown"
    assert row["admin_evidence"]["probe_error"] == "TimeoutError"
    assert "TRANSPORT_TAIL" in json.dumps(row["admin_evidence"])
    assert any("TRANSPORT_TAIL" in line for line in messages)
    assert client.calls == ["root", "root-control", "accountinfo"]


def test_actual_minio_carrier_keeps_each_unverified_pair_reason():
    from redposture_core.audit_models import AuditRecord
    from redposture_core.cli_args import parse_args
    from redposture_core.modules.minio.stage import build_minio_spec
    from redposture_core.stage_runtime import AuditCommandRunner, AuditCredentialRun

    args = parse_args(["minio", "-t", "127.0.0.1:9000", "--no-color"])
    runner = AuditCommandRunner(args=args, spec=build_minio_spec(args), emit_line=lambda *_: None)
    reasons = ["first gateway " + "x" * 700 + " FIRST_PAIR_TAIL", "second gateway SECOND_PAIR_TAIL"]
    history = []
    for index, reason in enumerate(reasons):
        credential = AuditCredentialRun(username="qa-key", password=str(index), source="provided")
        row = AuditRecord.from_mapping(
            {
                "host": "127.0.0.1",
                "port": 9000,
                "is_minio": True,
                "status": "detected",
                "credential_state": "verification_unavailable",
                "provided_credentials_ok": None,
                "credential_verification_reason": reason,
            },
            module="minio",
            service="minio",
        )
        history.append((credential, row))
    result = runner._with_attempted_credentials(history[-1][1], history, force=True).to_dict()
    assert [row.get("credential_verification_reason") for row in result["attempted_credentials"]] == reasons
    assert "\x1b" not in json.dumps(result)


def test_new_accepted_actor_cannot_inherit_old_unverified_reason(monkeypatch):
    client = AdminClient(users=MinioResponse(200, {}, b"{}"))
    monkeypatch.setattr(actions, "_client_for", lambda *_: client)
    prior = {
        "is_minio": True,
        "auth_required": True,
        "credential_state": "verification_unavailable",
        "credential_verification_reason": "STALE_PREVIOUS_ACTOR_REASON",
    }
    result = actions.auth_record(context(), prior)
    assert result["provided_credentials_ok"] is True and result["credential_state"] == "valid"
    assert "credential_verification_reason" not in result
    assert client.calls == ["root", "root-control", "accountinfo", "list_users", "list_canned_policies"]
