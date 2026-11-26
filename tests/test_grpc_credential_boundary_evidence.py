"""A header-presence gate does not independently verify the supplied secret.

All responses are controlled function results; this file opens no sockets and
does not invoke an application method.
"""

from __future__ import annotations

import base64
import json

import pytest

from redposture_core.console import Console
from redposture_core.modules.grpc import actions


def _rpc(status):
    return {"grpc_status": status, "call": {"is_grpc": status is not None}}


@pytest.mark.parametrize("password", ["123456", "ABCDEF", "1CE7D319-158A-4ADC-A393-C06D325BCFAF"])
def test_basic_format_only_gate_cannot_verify_the_password(monkeypatch, password):
    candidate = {"type": "basic", "username": "reader", "password": password, "source": "provided"}
    headers = []

    def health(*_args, **kwargs):
        header = kwargs.get("authorization")
        headers.append(header)
        if header is None:
            return _rpc(16)
        user, supplied = base64.b64decode(header.removeprefix("Basic ")).decode().split(":", 1)
        same_format = supplied.isdigit() if password.isdigit() else supplied.isalpha() and supplied.isupper()
        if "-" in password:
            same_format = len(supplied) == len(password) and all(
                (original == "-" and actual == "-")
                or (original.isdigit() and actual.isdigit())
                or (original in "ABCDEF" and actual in "ABCDEF")
                for original, actual in zip(password, supplied, strict=True)
            )
        return _rpc(0 if user == "reader" and len(supplied) == len(password) and same_format else 16)

    monkeypatch.setattr(actions, "_health_check_call", health)
    monkeypatch.setattr(actions, "_reflection_capability_call", lambda *_args, **_kwargs: _rpc(12))
    ok, matched, evidence = actions._try_credentials(
        "metadata.invalid",
        50051,
        timeout=1,
        use_tls=False,
        protocol_flavor="grpc",
        candidates=[candidate],
        health_access="auth_required",
        reflection_access="unsupported",
        required_capability="health",
    )
    assert ok is False and matched is None
    assert evidence["attempts"] == [{"candidate": candidate, "ok": False, "verdict": "unverified"}]
    assert evidence["health"]["grpc_status"] == 0
    assert len(headers) == 2 and headers[0] != headers[1]
    user, altered = base64.b64decode(headers[1].removeprefix("Basic ")).decode().split(":", 1)
    assert user == "reader" and len(altered) == len(password) and altered != password
    if "-" in password:
        assert altered.upper() == altered
    else:
        assert altered.isdigit() if password.isdigit() else altered.isalpha() and altered.isupper()


@pytest.mark.parametrize("auth_type", ["token", "basic"])
@pytest.mark.parametrize(
    "policy,boundary,verified,verdict",
    [
        ("any_metadata", "auth_required", False, "unverified"),
        ("control_unavailable", "auth_required", False, "unverified"),
        ("selective", "auth_required", True, "valid"),
        ("candidate_denied", "auth_required", False, "rejected"),
        ("selective", "anonymous", False, "unverified"),
    ],
)
def test_candidate_success_requires_secret_discrimination(monkeypatch, auth_type, policy, boundary, verified, verdict):
    if auth_type == "token":
        candidate = {"type": "token", "token": "known-candidate", "source": "provided"}
        expected_header = "Bearer known-candidate"
    else:
        candidate = {"type": "basic", "username": "reader", "password": "known-candidate", "source": "provided"}
        expected_header = "Basic " + base64.b64encode(b"reader:known-candidate").decode()
    calls = []
    detail = "transport-detail-" * 40 + "full-transport-tail"

    def health(*_args, **kwargs):
        authorization = kwargs.get("authorization")
        calls.append(authorization)
        if authorization is None:
            return _rpc(16)
        if policy == "any_metadata":
            return _rpc(0)
        if policy == "candidate_denied":
            return _rpc(16)
        if authorization == expected_header:
            return _rpc(0)
        if policy == "control_unavailable":
            echoed = authorization
            if auth_type == "basic":
                encoded = authorization.removeprefix("Basic ")
                echoed += " encoded=" + encoded + " decoded=" + base64.b64decode(encoded).decode().split(":", 1)[1]
            message = "candidate=known-candidate; control=" + echoed + "; " + detail
            if auth_type == "basic":
                raise ConnectionResetError(message)
            return {**_rpc(14), "error": message}
        return _rpc(16)

    monkeypatch.setattr(actions, "_health_check_call", health)
    monkeypatch.setattr(actions, "_reflection_capability_call", lambda *_args, **_kwargs: _rpc(12))
    ok, matched, evidence = actions._try_credentials(
        "metadata.invalid",
        50051,
        timeout=1,
        use_tls=False,
        protocol_flavor="grpc",
        candidates=[candidate],
        health_access=boundary,
        reflection_access="unsupported",
        required_capability="health",
    )
    assert ok is verified
    assert matched == (candidate if verified else None)
    assert evidence["attempts"] == [{"candidate": candidate, "ok": verified, "verdict": verdict}]
    assert calls.count(expected_header) == 1, "the candidate RPC must not be replayed for the negative control"
    if policy in {"any_metadata", "control_unavailable"}:
        assert evidence["health"]["grpc_status"] == 0, "completed candidate read evidence must survive"
    if policy == "control_unavailable":
        reason = evidence["verification_reason"]
        assert detail in reason and "candidate=known-candidate" in reason
        for header in calls:
            if header == expected_header:
                continue
            assert header not in reason
            if auth_type == "basic":
                encoded = header.removeprefix("Basic ")
                assert encoded not in reason and base64.b64decode(encoded).decode().split(":", 1)[1] not in reason
            else:
                assert header.removeprefix("Bearer ") not in reason


def _metadata_fakes(monkeypatch, *, policy, protocol="grpc", health_access="auth_required"):
    def health(*_args, **kwargs):
        authorization = kwargs.get("authorization")
        if health_access == "anonymous":
            code = 0
        elif authorization is None:
            code = 16
        elif authorization == "Bearer known-candidate" or policy == "any_metadata":
            code = 0
        else:
            code = 14 if policy == "control_unavailable" else 16
        return {
            **_rpc(code),
            "health_supported": True if code == 0 else None,
            "serving_status": "SERVING",
            "error": ("metadata control transport detail-" * 40 + "full-metadata-tail") if code == 14 else None,
        }

    monkeypatch.setattr(
        actions,
        "_detect_grpc_target",
        lambda *_args, **_kwargs: {
            "status": "detected",
            "is_grpc": True,
            "transport_mode": "plaintext",
            "protocol_flavor": protocol,
            "health_access": health_access,
            "reflection_access": "unsupported",
            "reflection_enabled": False,
            "health_supported": True,
        },
    )
    monkeypatch.setattr(actions, "_health_check_call", health)
    monkeypatch.setattr(actions, "_grpc_web_health_check_call", health)
    monkeypatch.setattr(actions, "_reflection_capability_call", lambda *_args, **_kwargs: _rpc(12))
    monkeypatch.setattr(
        actions,
        "_reflection_list_services_call",
        lambda *_args, **_kwargs: {**_rpc(12), "reflection_enabled": False, "services": []},
    )


@pytest.mark.parametrize("policy", ["any_metadata", "control_unavailable"])
def test_full_metadata_read_survives_unverified_identity(monkeypatch, policy):
    _metadata_fakes(monkeypatch, policy=policy)
    record = actions._audit_grpc_host(
        "metadata.invalid",
        50051,
        1,
        0,
        token="known-candidate",
        username=None,
        password=None,
        defcreds=False,
        preferred_scheme="http",
        run_deep_checks=True,
    )
    assert record["provided_credentials_ok"] is None
    assert record["is_grpc"] is True and record["auth_required"] is None
    assert record["health_access"] == "authenticated"
    assert record["health_checks"][0]["grpc_status"] == 0
    assert record["credential_verification_reason"]
    if policy == "control_unavailable":
        assert record["credential_verification_reason"].endswith("full-metadata-tail")


@pytest.mark.parametrize("surface", ["reflection", "grpc_web_health"])
def test_late_metadata_success_does_not_bypass_discrimination(monkeypatch, surface):
    protocol = "grpc-web" if surface == "grpc_web_health" else "grpc"
    _metadata_fakes(monkeypatch, policy="any_metadata", protocol=protocol, health_access="anonymous")
    if surface == "reflection":
        monkeypatch.setattr(
            actions,
            "_reflection_list_services_call",
            lambda *_args, **_kwargs: {
                **_rpc(0),
                "reflection_enabled": True,
                "services": ["qa.v1.Inventory"],
            },
        )
        monkeypatch.setattr(
            actions, "_reflection_file_descriptors_call", lambda *_args, **_kwargs: {**_rpc(0), "descriptor_bytes": []}
        )
        state = actions.GrpcLifecycleState(reflection_deep_auth_required=True)
    else:
        state = actions.GrpcLifecycleState(health_deep_auth_required=True)
    try:
        record = actions._audit_grpc_host(
            "metadata.invalid",
            50051,
            1,
            0,
            token="known-candidate",
            username=None,
            password=None,
            defcreds=False,
            preferred_scheme="http",
            run_deep_checks=True,
            _session_state=state,
        )
    finally:
        state.close()
    assert record["provided_credentials_ok"] is None
    if surface == "reflection":
        assert record["services"] == ["qa.v1.Inventory"]
    else:
        assert record["health_checks"][0]["grpc_status"] == 0


def test_explicit_invoke_result_is_not_an_independent_identity_verifier(monkeypatch):
    _metadata_fakes(monkeypatch, policy="any_metadata", health_access="anonymous")
    calls = []

    def invoke(*_args, **kwargs):
        calls.append(kwargs)
        return {"status": "ok", "grpc_status": 0, "response": {"label": "completed response"}}

    monkeypatch.setattr(actions, "_invoke_unary_method", invoke)
    record = actions._audit_grpc_host(
        "metadata.invalid",
        50051,
        1,
        0,
        token="known-candidate",
        username=None,
        password=None,
        defcreds=False,
        preferred_scheme="http",
        run_deep_checks=True,
        invoke_path="qa.v1.Inventory/GetStatus",
        invoke_request_json={},
    )
    assert record["provided_credentials_ok"] is None
    assert record["invoke_access"] == "authenticated"
    assert record["invoke_result"]["response"] == {"label": "completed response"}
    assert len(calls) == 1, "never replay a user-selected application RPC as a negative control"


@pytest.mark.parametrize("auth_type", ["basic", "token"])
@pytest.mark.parametrize("attempted", [False, True])
def test_only_actual_unverified_attempt_gets_a_compact_clean_line(auth_type, attempted, capsys):
    reason = "negative control did not distinguish the candidate: " + "full-detail-" * 40
    record = {
        "host": "metadata.invalid",
        "port": 50051,
        "status": "detected",
        "is_grpc": True,
        "provided_credentials": True,
        "provided_credential_type": auth_type,
        "provided_username": "reader",
        "provided_password": "qa:password",
        "provided_credentials_ok": None,
        "credential_verification_attempted": attempted,
        "credential_verification_reason": reason,
    }
    line = actions._format_record(record, "txt")
    if not attempted:
        assert line == ""
        return
    label = "reader:qa:password" if auth_type == "basic" else "token"
    assert "[*] " + label in line and "[-]" not in line and "[+]" not in line
    assert "(unverified: credential verification unavailable)" in line
    assert reason not in line
    assert actions._render_colored_grpc_line(Console(no_color=True), line)
    assert "\x1b" not in capsys.readouterr().out
    assert actions._render_colored_grpc_line(Console(no_color=False), line)
    colored = capsys.readouterr().out
    assert "\x1b[1;38;5;208m" in colored
    raw = actions._format_record(record, "json")
    assert json.loads(raw)["credential_verification_reason"] == reason
    assert "\x1b" not in raw and "object at" not in raw


@pytest.mark.parametrize(
    "control_status,control_framed,expected",
    [
        (16, True, True),
        (7, True, False),
        (0, True, False),
        (12, True, False),
        (14, True, False),
        (None, True, False),
        (16.0, True, False),
        (16, False, False),
        (16, "True", False),
    ],
)
def test_only_typed_unauthenticated_control_discriminates_a_secret(
    monkeypatch, control_status, control_framed, expected
):
    candidate = {"type": "token", "token": "known-candidate", "source": "provided"}
    calls = []

    def health(*_args, **kwargs):
        authorization = kwargs.get("authorization")
        calls.append(authorization)
        if authorization == "Bearer known-candidate":
            return _rpc(0)
        return {"grpc_status": control_status, "call": {"is_grpc": control_framed}}

    monkeypatch.setattr(actions, "_health_check_call", health)
    monkeypatch.setattr(actions, "_reflection_capability_call", lambda *_args, **_kwargs: _rpc(12))
    ok, matched, evidence = actions._try_credentials(
        "metadata.invalid",
        50051,
        timeout=1,
        use_tls=False,
        protocol_flavor="grpc",
        candidates=[candidate],
        health_access="auth_required",
        reflection_access="unsupported",
        required_capability="health",
    )
    assert ok is expected and matched == (candidate if expected else None)
    assert evidence["attempts"][0]["verdict"] == ("valid" if expected else "unverified")
    assert calls.count("Bearer known-candidate") == 1


@pytest.mark.parametrize(
    "candidate",
    [
        {"type": "token", "token": "prefix-secret-12345", "source": "provided"},
        {"type": "token", "token": "1ce7d319-158a-4adc-a393-c06d325bcf14", "source": "provided"},
        {"type": "token", "token": "eyJhbGciOiJIUzI1NiJ9.e30.AAECAwQ", "source": "provided"},
        {"type": "basic", "username": " qa actor ", "password": "known-candidate", "source": "provided"},
    ],
)
def test_control_preserves_credential_shape_and_stays_out_of_attempt_history(monkeypatch, candidate):
    expected = actions._credential_auth_header(candidate)
    headers = []

    def health(*_args, **kwargs):
        authorization = kwargs.get("authorization")
        headers.append(authorization)
        return _rpc(0 if authorization == expected else 16)

    monkeypatch.setattr(actions, "_health_check_call", health)
    monkeypatch.setattr(actions, "_reflection_capability_call", lambda *_args, **_kwargs: _rpc(12))
    ok, matched, evidence = actions._try_credentials(
        "metadata.invalid",
        50051,
        timeout=1,
        use_tls=False,
        protocol_flavor="grpc",
        candidates=[candidate],
        health_access="auth_required",
        reflection_access="unsupported",
        required_capability="health",
    )
    assert ok is True and matched == candidate
    assert len(headers) == 2 and headers[0] == expected and headers[1] != expected
    if candidate["type"] == "basic":
        control = base64.b64decode(headers[1].removeprefix("Basic ")).decode()
        user, password = control.split(":", 1)
        assert user == candidate["username"] and password != candidate["password"]
    else:
        original = candidate["token"]
        control = headers[1].removeprefix("Bearer ")
        assert len(control) == len(original)
        if original.count(".") == 2:
            before, after = original.split("."), control.split(".")
            assert before[:2] == after[:2] and before[2][1:] == after[2][1:]
            assert base64.urlsafe_b64decode(before[2] + "=") != base64.urlsafe_b64decode(after[2] + "=")
        else:
            assert control[:-1] == original[:-1]
    assert len(evidence["attempts"]) == 1 and headers[1] not in json.dumps(evidence)


@pytest.mark.parametrize("shared_error", [False, True])
def test_candidate_rpc_errors_remain_complete_in_json_and_debug(monkeypatch, shared_error):
    password = "candidate@password"
    health_error = "candidate Health unavailable for " + password + ": " + "health-detail-" * 40 + "health-tail"
    reflection_error = (
        health_error
        if shared_error
        else "candidate Reflection unavailable: " + "reflection-detail-" * 40 + "reflection-tail"
    )
    monkeypatch.setattr(
        actions,
        "_detect_grpc_target",
        lambda *_args, **_kwargs: {
            "status": "detected",
            "is_grpc": True,
            "transport_mode": "plaintext",
            "protocol_flavor": "grpc",
            "health_access": "auth_required",
            "reflection_access": "auth_required",
        },
    )
    health = {**_rpc(14), "error": health_error}
    reflection = {**_rpc(14), "error": reflection_error}
    monkeypatch.setattr(actions, "_health_check_call", lambda *_args, **_kwargs: health)
    monkeypatch.setattr(actions, "_reflection_capability_call", lambda *_args, **_kwargs: reflection)
    events = []
    record = actions._call_audit_grpc_host_with_stage_debug(
        "metadata.invalid",
        50051,
        1,
        0,
        token=None,
        username="reader",
        password=password,
        defcreds=False,
        preferred_scheme="http",
        debug=True,
        run_deep_checks=False,
        debug_emit=events.append,
    )
    assert record["is_grpc"] is True and record["provided_credentials_ok"] is None
    assert record["credential_verification_attempted"] is True and record["status"] == "detected"
    saved = json.loads(actions._format_record(record, "json"))
    reason = saved["credential_verification_reason"]
    for error in {health_error, reflection_error}:
        assert reason.count(error) == 1
        assert "\n".join(events).count(error) == 1
    assert password in reason and saved["provided_password"] == password
    assert health_error not in actions._format_record(record, "txt")
    assert "\x1b" not in actions._format_record(record, "json")
