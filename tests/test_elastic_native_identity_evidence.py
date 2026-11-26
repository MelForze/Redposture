"""Native authentication requires evidence for the exact submitted secret."""

from __future__ import annotations

import json
from typing import Any

import pytest

from redposture_core.modules.elastic import actions


def _probe(monkeypatch: Any, request: Any, *, token: bool = False, fallback: bool = False) -> Any:
    def wrapped(_host: str, _port: int, path: str, _timeout: float, **kwargs: Any) -> Any:
        if fallback and path != "/":
            return 404, b"{}", {}, None
        return request(path, kwargs.get("headers") or {})

    monkeypatch.setattr(actions, "_elastic_request", wrapped)
    return actions._probe_authenticate(
        "qa.invalid",
        9200,
        1,
        scheme="http",
        insecure=False,
        ca_file=None,
        auth_headers=actions._elastic_headers(
            username=None if token else "qa",
            password=None if token else "correct",
            api_token="known-key" if token else None,
        ),
        vendor="elasticsearch",
        expected_username=None if token else "qa",
        anonymous_status=401,
        capability_state=actions.ElasticLifecycleState(),
    )


@pytest.mark.parametrize("fallback", [False, True])
@pytest.mark.parametrize(
    "payload",
    [
        b"<html>proxy login required</html>",
        b"Unauthorized",
        b"{}",
        b'{"error":{"type":"security_exception","reason":"backend unavailable"}}',
    ],
)
def test_generic_401_does_not_reject_native_credentials(monkeypatch: Any, fallback: bool, payload: bytes) -> None:
    result = _probe(monkeypatch, lambda *_: (401, payload, {}, None), fallback=fallback)
    assert result.valid is None and actions._auth_probe_status(result) == "unverified"
    assert result.detail and result.detail["response_body"] == payload.decode()


@pytest.mark.parametrize("fallback", [False, True])
@pytest.mark.parametrize(
    "reason",
    [
        "backend unavailable",
        "license expired",
        "action unauthorized",
        "action [cluster:monitor/main] is unauthorized for user [other]",
    ],
)
def test_security_exception_without_scoped_authorization_does_not_accept(
    monkeypatch: Any, fallback: bool, reason: str
) -> None:
    payload = json.dumps({"error": {"type": "security_exception", "reason": reason}}).encode()
    result = _probe(monkeypatch, lambda *_: (403, payload, {}, None), fallback=fallback)
    assert result.valid is None and result.username is None
    assert reason in json.dumps(result.detail)


@pytest.mark.parametrize("token", [False, True])
@pytest.mark.parametrize("policy", ["public", "any-secret", "reflect-user"])
def test_identity_success_is_not_proof_without_secret_specific_controls(
    monkeypatch: Any, token: bool, policy: str
) -> None:
    def request(_path: str, headers: dict[str, str]) -> Any:
        authorization = headers.get("Authorization", "")
        if not authorization and policy != "public":
            return (
                401,
                b'{"error":{"type":"security_exception","reason":"missing authentication credentials"}}',
                {},
                None,
            )
        return 200, b'{"username":"qa","roles":["reader"]}', {}, None

    result = _probe(monkeypatch, request, token=token)
    assert result.valid is None and actions._auth_probe_status(result) == "unverified"
    assert result.error and "control" in result.error


@pytest.mark.parametrize("token", [False, True])
@pytest.mark.parametrize("control_fault", ["timeout", "429", "503", "malformed401"])
def test_control_fault_is_unknown_and_preserves_full_reason(monkeypatch: Any, token: bool, control_fault: str) -> None:
    candidate = actions._elastic_headers(
        username=None if token else "qa",
        password=None if token else "correct",
        api_token="known-key" if token else None,
    )
    full = "gateway diagnostic " + "x" * 600

    def request(_path: str, headers: dict[str, str]) -> Any:
        if headers.get("Authorization") == candidate.get("Authorization"):
            return 200, b'{"username":"qa","roles":["reader"]}', {}, None
        if control_fault == "timeout":
            return 0, b"", {}, full
        status = 401 if control_fault == "malformed401" else int(control_fault)
        return status, full.encode(), {}, None

    result = _probe(monkeypatch, request, token=token)
    assert result.valid is None and result.detail
    assert full in json.dumps(result.detail), "control diagnostic was lost or clipped"


@pytest.mark.parametrize("token", [False, True])
def test_real_typed_credential_rejection_remains_negative(monkeypatch: Any, token: bool) -> None:
    reason = (
        "unable to authenticate with provided credentials"
        if token
        else "unable to authenticate user [qa] for REST request [/_security/_authenticate]"
    )
    result = _probe(
        monkeypatch,
        lambda *_: (401, json.dumps({"error": {"type": "security_exception", "reason": reason}}).encode(), {}, None),
        token=token,
    )
    assert result.valid is False and actions._auth_probe_status(result) == "rejected"


@pytest.mark.parametrize("token", [False, True])
def test_protected_identity_with_rejected_invalid_secret_remains_verified(monkeypatch: Any, token: bool) -> None:
    candidate = actions._elastic_headers(
        username=None if token else "qa",
        password=None if token else "correct",
        api_token="known-key" if token else None,
    )
    calls = []

    def request(path: str, headers: dict[str, str]) -> Any:
        calls.append((path, headers.get("Authorization")))
        if headers.get("Authorization") == candidate.get("Authorization"):
            return 200, b'{"username":"qa","roles":["reader"]}', {}, None
        return (
            401,
            b'{"error":{"type":"security_exception","reason":"unable to authenticate with provided credentials"}}',
            {},
            None,
        )

    result = _probe(monkeypatch, request, token=token)
    assert result.valid is True and result.username == "qa"
    assert len(calls) == 3 and all(path == "/_security/_authenticate" for path, _ in calls)
    assert calls[1][1] is None and calls[2][1] not in {None, candidate["Authorization"]}


@pytest.mark.parametrize("fallback", [False, True])
def test_scoped_native_denial_confirms_secret_without_claiming_identity(monkeypatch: Any, fallback: bool) -> None:
    candidate = actions._elastic_headers(username="qa", password="correct", api_token=None)

    def request(_path: str, headers: dict[str, str]) -> Any:
        if headers.get("Authorization") == candidate["Authorization"]:
            return (
                403,
                b'{"error":{"type":"security_exception","reason":"action [cluster:monitor/main] is unauthorized for user [qa] with effective roles []"}}',
                {},
                None,
            )
        return (
            401,
            b'{"error":{"type":"security_exception","reason":"unable to authenticate with provided credentials"}}',
            {},
            None,
        )

    result = _probe(monkeypatch, request, fallback=fallback)
    assert result.valid is True and result.username is None
    assert actions._auth_probe_status(result) == "accepted"


def test_missing_authorization_is_not_rejection_of_supplied_secret(monkeypatch: Any) -> None:
    result = _probe(
        monkeypatch,
        lambda *_: (
            401,
            b'{"error":{"type":"security_exception","reason":"missing authentication credentials for REST request"}}',
            {},
            None,
        ),
    )
    assert result.valid is None


def test_other_username_rejection_is_not_attributed_to_candidate(monkeypatch: Any) -> None:
    result = _probe(
        monkeypatch,
        lambda *_: (
            401,
            b'{"error":{"type":"security_exception","reason":"unable to authenticate user [other] for REST request"}}',
            {},
            None,
        ),
    )
    assert result.valid is None


@pytest.mark.parametrize("vendor", ["opensearch", "elasticsearch", None])
@pytest.mark.parametrize("realm", ["OpenSearch Security", "gateway"])
def test_plaintext_denial_requires_native_opensearch_contract(vendor: str | None, realm: str) -> None:
    assert actions._native_auth_rejected(
        401, b"Unauthorized", {"WWW-Authenticate": f'Basic realm="{realm}"'}, vendor
    ) is (vendor == "opensearch" and realm == "OpenSearch Security")


@pytest.mark.parametrize("status", [200, 401, 403])
@pytest.mark.parametrize("fallback", [False, True])
def test_truncated_identity_response_never_confirms_or_rejects(monkeypatch: Any, status: int, fallback: bool) -> None:
    payload = {
        200: b'{"username":"qa","roles":[]}',
        401: b'{"error":{"type":"security_exception","reason":"unable to authenticate user [qa]"}}',
        403: b'{"error":{"type":"security_exception","reason":"action [cluster:monitor/main] is unauthorized for user [qa]"}}',
    }[status]
    result = _probe(
        monkeypatch, lambda *_: (status, payload, {actions._RESPONSE_TRUNCATED_HEADER: "true"}, None), fallback=fallback
    )
    assert result.valid is None and result.username is None
    assert result.error and "truncated" in result.error


@pytest.mark.parametrize("token", [False, True])
def test_different_anonymous_user_does_not_hide_valid_secret(monkeypatch: Any, token: bool) -> None:
    candidate = actions._elastic_headers(
        username=None if token else "qa",
        password=None if token else "correct",
        api_token="known-key" if token else None,
    )

    def request(_path: str, headers: dict[str, str]) -> Any:
        authorization = headers.get("Authorization")
        if authorization == candidate["Authorization"]:
            return 200, b'{"username":"qa","roles":[]}', {}, None
        if authorization is None:
            return 200, b'{"username":"anonymous","roles":["public-reader"]}', {}, None
        return (
            401,
            b'{"error":{"type":"security_exception","reason":"unable to authenticate with provided credentials"}}',
            {},
            None,
        )

    result = _probe(monkeypatch, request, token=token)
    assert result.valid is True and result.username == "qa"


@pytest.mark.parametrize("token", [False, True])
def test_unverified_secret_never_runs_active_or_read_capability_probes(monkeypatch: Any, token: bool) -> None:
    from types import SimpleNamespace

    from redposture_core.stage_runtime import AuditCredentialRun

    monkeypatch.setattr(actions, "_elastic_request", lambda *_a, **_k: (200, b'{"username":"qa","roles":[]}', {}, None))
    monkeypatch.setattr(actions, "_activate_lifecycle_session", lambda *_: None)

    def forbidden(*_a: Any, **_k: Any) -> Any:
        pytest.fail("unverified credentials must not run active probes or borrow anonymous rights")

    monkeypatch.setattr(actions, "_probe_credential_resource_access", forbidden)
    monkeypatch.setattr(actions, "_probe_credential_write_delete_access", forbidden)
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=9200,
        args=SimpleNamespace(timeout=1, ca_file=None),
        lifecycle_state=actions.ElasticLifecycleState(),
        credential=AuditCredentialRun(
            username=None if token else "qa",
            password=None if token else "correct",
            token="known-key" if token else None,
            source="provided",
        ),
    )
    record = actions.authenticate_elastic(
        ctx,
        {
            "scheme": "http",
            "vendor": "elasticsearch",
            "auth_required": True,
            "anonymous_root_status": 401,
            "server_version": "8.15.0",
        },
        {},
    )
    assert record["auth_valid"] is None and record["credential_accepted"] is False
    assert record["identity_verified"] is False and record["auth_probe_status"] == "unverified"
    assert record["auth_error_detail"] and record["credential_verification"]["status"] == "unverified"


def test_each_candidate_and_target_gets_independent_secret_controls(monkeypatch: Any) -> None:
    seen = []

    def request(host: str, port: int, path: str, timeout: float, **kwargs: Any) -> Any:
        authorization = (kwargs.get("headers") or {}).get("Authorization")
        seen.append((host, port, path, authorization))
        known = actions._elastic_headers(username="qa", password="one" if port == 9201 else "two", api_token=None)[
            "Authorization"
        ]
        if authorization == known:
            return 200, b'{"username":"qa","roles":[]}', {}, None
        return (
            401,
            b'{"error":{"type":"security_exception","reason":"unable to authenticate with provided credentials"}}',
            {},
            None,
        )

    monkeypatch.setattr(actions, "_elastic_request", request)
    for port, password, expected in [
        (9201, "one", True),
        (9201, "two", False),
        (9202, "one", False),
        (9202, "two", True),
        (9201, "one", True),
    ]:
        result = actions._probe_authenticate(
            "qa.invalid",
            port,
            1,
            scheme="http",
            insecure=False,
            ca_file=None,
            auth_headers=actions._elastic_headers(username="qa", password=password, api_token=None),
            vendor="elasticsearch",
            expected_username="qa",
            capability_state=actions.ElasticLifecycleState(),
        )
        assert result.valid is expected
    assert len(seen) == 11
    invalid_controls = [
        row[3]
        for row in seen
        if row[3]
        and row[3]
        not in {
            actions._elastic_headers(username="qa", password=p, api_token=None)["Authorization"] for p in ["one", "two"]
        }
    ]
    assert len(invalid_controls) == len(set(invalid_controls)) == 3


def test_direct_unverified_record_never_renders_credentials_invalid() -> None:
    record = {
        "host": "qa.invalid",
        "port": 9200,
        "status": "auth_required",
        "provided_credentials": True,
        "provided_username": "qa",
        "provided_password": "wrong",
        "auth_valid": None,
        "auth_probe_status": "unverified",
    }
    line = actions._format_record(record, "txt")
    assert "[-]" not in line and "credentials invalid" not in line


def test_every_accepted_without_identity_attempt_keeps_success_marker() -> None:
    attempts = [
        {"username": user, "password": "secret", "status": "valid_credentials", "auth_probe_status": "accepted"}
        for user in ["one", "two"]
    ]
    record = {"host": "qa.invalid", "port": 9200, "status": "valid_credentials", "attempted_credentials": attempts}
    lines = actions._format_credential_attempts_records(record, "txt")
    assert len(lines) == 2 and all("[+]" in line for line in lines)
    assert "one:secret" in lines[0] and "two:secret" in lines[1]


@pytest.mark.parametrize("mode", ["generic401", "generic403", "public", "any-secret"])
@pytest.mark.parametrize("output_format", ["txt", "json"])
def test_full_cli_keeps_unverified_native_context_and_never_writes(
    tmp_path: Any, mode: str, output_format: str
) -> None:
    import subprocess
    import sys
    from pathlib import Path

    from scripts.performance_http_fixtures import response
    from scripts.performance_http_server import AsyncHttpFixture

    seen = []

    def router(method: str, path: str, headers: Any, body: Any, host: Any) -> Any:
        seen.append((method, path, headers.get(b"authorization")))
        if path == "/_security/_authenticate":
            if mode == "generic401":
                return response(401, "<html>gateway rejected</html>")
            if mode == "generic403":
                return response(403, {"error": {"type": "security_exception", "reason": "backend unavailable"}})
            if mode == "public" or headers.get(b"authorization"):
                return response(200, {"username": "qa", "roles": []})
        return response(
            401,
            {
                "error": {
                    "type": "security_exception",
                    "reason": "missing authentication credentials for REST request",
                },
                "status": 401,
            },
            headers={"X-Elastic-Product": "Elasticsearch"},
        )

    peer = AsyncHttpFixture(router)
    peer.start()
    output = tmp_path / ("result." + output_format)
    try:
        result = subprocess.run(
            [
                sys.executable,
                "redposture.py",
                "elastic",
                "-t",
                f"http://127.0.0.1:{peer.port}",
                "-u",
                "qa",
                "-p",
                "wrong",
                "--timeout",
                "1",
                "-r",
                "0",
                "--no-color",
                "--debug",
                "-f",
                output_format,
                "-o",
                str(output),
            ],
            cwd=Path(__file__).resolve().parents[1],
            capture_output=True,
            text=True,
            timeout=20,
        )
    finally:
        peer.close()
    assert result.returncode == 0, result.stderr
    saved = output.read_text()
    assert "\x1b" not in saved + result.stdout
    if output_format == "json":
        record = json.loads(saved)
        assert record["is_elastic"] is True and record["auth_valid"] is None
        assert record["credential_accepted"] is False and record["identity_verified"] is False
        assert record["attempted_credentials"][0]["auth_probe_status"] == "unverified"
        assert record["auth_error_detail"]
    else:
        assert "[+] qa:wrong" not in saved and "[-] qa:wrong" not in saved
        assert "credentials invalid" not in saved and "qa:wrong" in saved
    assert all(method == "GET" for method, _path, _auth in seen)
    assert not peer.errors and peer.stats["active"] == 0
