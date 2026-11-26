"""Native identity, request access and incomplete verifier responses stay distinct."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.modules.kubeapi import actions


def review(username: Any = "system:serviceaccount:qa:reader", groups: Any = None) -> dict[str, Any]:
    user = {"username": username}
    if groups is not None:
        user["groups"] = groups
    return {"apiVersion": "authentication.k8s.io/v1", "kind": "SelfSubjectReview", "status": {"userInfo": user}}


def context() -> Any:
    state = actions.KubeApiLifecycleState(
        host="qa.invalid",
        port=6443,
        use_https=True,
        insecure=False,
        anonymous_namespace_status=403,
        anonymous_access="denied",
    )
    return SimpleNamespace(
        lifecycle_state=state,
        host="qa.invalid",
        port=6443,
        args=SimpleNamespace(timeout=1, retries=0),
        credential=SimpleNamespace(token="candidate", username=None, password=None, source="provided"),
    )


@pytest.mark.parametrize("username", [1, True, ["reader"], {"name": "reader"}, None, ""])
def test_self_review_requires_a_string_principal(monkeypatch: Any, username: Any) -> None:
    ctx = context()
    monkeypatch.setattr(
        actions, "_lifecycle_request_json_with_retries", lambda *_a, **_k: (201, review(username), {}, None)
    )
    verdict, identity, error = actions._verify_self_subject_review(ctx, ctx.lifecycle_state, "candidate")
    assert verdict is None and identity is None and error


@pytest.mark.parametrize("groups", ["system:authenticated", {"role": "admin"}, [1], [None], [True], [["admin"]]])
def test_self_review_malformed_groups_do_not_supply_identity(monkeypatch: Any, groups: Any) -> None:
    ctx = context()
    monkeypatch.setattr(
        actions, "_lifecycle_request_json_with_retries", lambda *_a, **_k: (201, review(groups=groups), {}, None)
    )
    verdict, identity, error = actions._verify_self_subject_review(ctx, ctx.lifecycle_state, "candidate")
    assert verdict is None and identity is None and error


@pytest.mark.parametrize(
    ("status", "payload", "error", "expected"),
    [
        (401, {"message": "Unauthorized"}, None, None),
        (401, None, "incomplete RESP-equivalent HTTP body " + "x" * 500, None),
        (
            401,
            {"apiVersion": "v1", "kind": "Status", "status": "Failure", "reason": "Unauthorized", "code": 401},
            "response truncated",
            None,
        ),
        (
            401,
            {"apiVersion": "v1", "kind": "Status", "status": "Failure", "reason": "Unauthorized", "code": 401},
            None,
            False,
        ),
        (201, review(), "response truncated", None),
        (201, review(groups=[]), None, True),
        (201, review(groups=["system:authenticated", "qa"]), None, True),
        (201, review("system:anonymous", ["system:unauthenticated"]), None, False),
        (403, {"kind": "Status", "reason": "Forbidden"}, None, None),
        (429, None, "rate limited " + "x" * 500, None),
    ],
)
def test_self_review_complete_native_verdict_is_required(
    monkeypatch: Any, status: int, payload: Any, error: str | None, expected: bool | None
) -> None:
    ctx = context()
    monkeypatch.setattr(actions, "_lifecycle_request_json_with_retries", lambda *_a, **_k: (status, payload, {}, error))
    verdict, identity, reason = actions._verify_self_subject_review(ctx, ctx.lifecycle_state, "candidate")
    assert verdict is expected
    if error:
        assert reason == error
    if expected is True:
        assert identity == "system:serviceaccount:qa:reader" and reason is None
    elif expected is None:
        assert identity is None and reason


@pytest.mark.parametrize("ns_status", [401, 403])
@pytest.mark.parametrize("verdict", [None, True, False])
def test_lifecycle_namespace_denial_is_not_itself_an_invalid_secret(
    monkeypatch: Any, ns_status: int, verdict: bool | None
) -> None:
    ctx = context()
    reason = "verifier unavailable " + "x" * 500 if verdict is None else None
    monkeypatch.setattr(actions, "_probe_namespace_access", lambda *_a, **_k: (False, ns_status, "request denied"))
    monkeypatch.setattr(
        actions, "_verify_self_subject_review", lambda *_a, **_k: (verdict, "qa:reader" if verdict else None, reason)
    )
    monkeypatch.setattr(actions, "_probe_pod_access", lambda *_a, **_k: (False, 403, "Forbidden"))
    record = actions.authenticate_kubeapi(ctx, {"is_kubeapi": True, "auth_required": True}, {})
    assert record["auth_valid"] is verdict
    assert record["can_list_namespaces"] is False
    if verdict is None:
        assert record["auth_error"] == reason and record["status"] == "auth_unverified"
    if verdict is True:
        assert record["auth_verified_identity"] == "qa:reader"


def legacy_record(
    monkeypatch: Any,
    anon: tuple[Any, int, Any],
    candidate: tuple[Any, int, Any],
    verdict: bool | None,
    *,
    shared: bool = False,
) -> tuple[dict[str, Any], list[Any]]:
    monkeypatch.setattr(
        actions,
        "_api_get_json",
        lambda *_a, **_k: (200, {"major": "1", "minor": "36", "gitVersion": "v1.36.1"}, {}, None),
    )
    monkeypatch.setattr(actions, "_list_namespaces", lambda *_a, **kw: anon if kw.get("token") is None else candidate)
    monkeypatch.setattr(actions, "_probe_pod_access", lambda *_a, **_k: (False, 403, "Forbidden"))
    calls = []

    def verify(_ctx: Any, _state: Any, token: Any, **_kwargs: Any) -> tuple[Any, Any, Any]:
        calls.append(token)
        if token is None:
            return (True, "qa:shared", None) if shared else (False, "system:anonymous", "anonymous")
        return (
            verdict,
            "qa:shared" if shared else "qa:reader" if verdict else None,
            "verifier unavailable" if verdict is None else None,
        )

    monkeypatch.setattr(actions, "_verify_self_subject_review", verify)
    record = actions._audit_kubeapi_host(
        "qa.invalid",
        6443,
        1,
        0,
        use_https=True,
        insecure=False,
        ca_file=None,
        token="candidate",
        username=None,
        password=None,
        namespace_filters=[],
        show_namespaces=False,
        show_pods=False,
        show_secrets=False,
        exec_pod=None,
        exec_command=None,
        run_deep_checks=True,
    )
    return record, calls


@pytest.mark.parametrize("status", [401, 403])
@pytest.mark.parametrize("verdict", [None, True, False])
def test_legacy_namespace_denial_uses_identity_verdict(monkeypatch: Any, status: int, verdict: bool | None) -> None:
    record, calls = legacy_record(monkeypatch, (None, 403, "Forbidden"), (None, status, "denied"), verdict)
    assert record["is_kubeapi"] is True and record["auth_valid"] is verdict
    assert record["can_list_namespaces"] is False
    assert calls == (["candidate", None] if verdict is True else ["candidate"])
    if verdict is None:
        assert record["auth_error"] == "verifier unavailable"


def test_legacy_public_list_with_same_identity_is_not_candidate_proof(monkeypatch: Any) -> None:
    record, calls = legacy_record(monkeypatch, (["public"], 200, None), (["public"], 200, None), True, shared=True)
    assert record["auth_valid"] is None and record["can_list_namespaces"] is True
    assert calls == ["candidate", None]


def test_legacy_protected_read_still_proves_token_without_review(monkeypatch: Any) -> None:
    record, calls = legacy_record(monkeypatch, (None, 403, "Forbidden"), (["qa"], 200, None), None)
    assert record["auth_valid"] is True and record["can_list_namespaces"] is True
    assert calls == []


@pytest.mark.parametrize("principal", [" qa:reader ", "данные", " system:anonymous "])
def test_self_review_preserves_the_opaque_principal(monkeypatch: Any, principal: str) -> None:
    ctx = context()
    monkeypatch.setattr(
        actions, "_lifecycle_request_json_with_retries", lambda *_a, **_k: (201, review(principal), {}, None)
    )
    assert actions._verify_self_subject_review(ctx, ctx.lifecycle_state, "candidate") == (True, principal, None)


def test_self_review_optional_null_groups_remains_compatible(monkeypatch: Any) -> None:
    ctx = context()
    payload = review()
    payload["status"]["userInfo"]["groups"] = None
    monkeypatch.setattr(actions, "_lifecycle_request_json_with_retries", lambda *_a, **_k: (201, payload, {}, None))
    assert actions._verify_self_subject_review(ctx, ctx.lifecycle_state, "candidate") == (
        True,
        "system:serviceaccount:qa:reader",
        None,
    )
