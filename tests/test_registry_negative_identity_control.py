"""An identity response must discriminate the submitted secret from a wrong one."""

from __future__ import annotations

import base64
import json

import pytest

from redposture_core.modules.registry import actions

CASES = [("harbor", False), ("harbor", True), ("nexus", False), ("docker-registry", False), ("docker-registry", True)]
MARKER = {"docker-distribution-api-version": "registry/2.0"}
REASON = "controlled verifier transport failed: " + "full-detail-" * 50


@pytest.mark.parametrize("product,token_mode", CASES)
@pytest.mark.parametrize(
    "control", ["accepted", "rejected", "forbidden", "rate_limit", "unavailable", "reset", "incomplete", "issuer_error"]
)
def test_positive_identity_requires_an_independent_rejected_secret(monkeypatch, product, token_mode, control):
    candidate = actions._auth_headers(
        None if token_mode else "reader", None if token_mode else "correct", "opaque-token" if token_mode else None
    )
    calls = []
    handed_off = []
    candidate_probe = None
    body = json.dumps(
        {"username": "reader", "user_id": 7}
        if product == "harbor"
        else [{"userId": "reader"}]
        if product == "nexus"
        else {}
    ).encode()

    def request(_host, _port, method, path, timeout, *, headers=None):
        nonlocal candidate_probe
        fields = dict(headers or {})
        calls.append((method, path, fields))
        assert method == "GET" and timeout == 1
        if not fields:
            return 401, b"", MARKER, None
        if fields == candidate:
            candidate_probe = (200, body, MARKER, None)
            return candidate_probe
        authorization = fields["Authorization"]
        if token_mode:
            assert authorization.startswith("Bearer ") and authorization != candidate["Authorization"]
        else:
            decoded = base64.b64decode(authorization.removeprefix("Basic ")).decode()
            assert decoded.startswith("reader:") and decoded != "reader:correct"
        if control == "accepted":
            return 200, body, MARKER, None
        if control == "reset":
            return 0, b"", {}, REASON
        if control == "incomplete":
            return 401, b"", MARKER, REASON
        if control == "issuer_error":
            return 401, b"", {**MARKER, "x-redposture-bearer-error": REASON}, None
        return {"rejected": 401, "forbidden": 403, "rate_limit": 429, "unavailable": 503}[control], b"", MARKER, None

    monkeypatch.setattr(actions, "_http_request", request)
    verified, reason = actions._verify_registry_credential(
        product,
        "qa.invalid",
        443,
        1,
        None if token_mode else "reader",
        None if token_mode else "correct",
        "opaque-token" if token_mode else None,
        anonymous_probe=(401, b"", MARKER, None),
        on_verified_probe=handed_off.append,
    )
    expected = control == "rejected" or (control == "issuer_error" and token_mode)
    assert verified is (True if expected else None)
    assert reason is None if expected else bool(reason)
    controls = [fields for _method, _path, fields in calls if fields and fields != candidate]
    assert len(controls) == 1
    assert handed_off == ([candidate_probe] if expected and product == "docker-registry" else [])
    if control in {"reset", "incomplete"} or (control == "issuer_error" and not token_mode):
        assert REASON in reason


@pytest.mark.parametrize("product,token_mode", CASES)
def test_candidate_rejection_is_not_changed_by_a_control_request(monkeypatch, product, token_mode):
    calls = []

    def request(*args, **kwargs):
        calls.append((args, kwargs))
        return 401, b"", MARKER, None

    monkeypatch.setattr(actions, "_http_request", request)
    verified, reason = actions._verify_registry_credential(
        product,
        "qa.invalid",
        443,
        1,
        None if token_mode else "reader",
        None if token_mode else "wrong",
        "wrong-token" if token_mode else None,
        anonymous_probe=(401, b"", MARKER, None),
    )
    assert verified is False and reason
    assert len(calls) == 1
