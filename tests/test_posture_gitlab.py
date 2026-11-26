"""GitLab's raw own-user flags are metadata, not tested operation permission."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.modules.gitlab import actions

FIELDS = (
    "bot",
    "can_create_group",
    "can_create_project",
    "external",
    "is_admin",
    "locked",
    "private_profile",
    "two_factor_enabled",
)


@pytest.fixture(autouse=True)
def restore_transport():
    previous = getattr(actions._THREAD_LOCAL_HTTP, "state", None)
    yield
    actions._THREAD_LOCAL_HTTP.state = previous


@pytest.mark.parametrize("mode", ["mixed", "inverse", "null", "missing", "foreign_nested"])
def test_verified_profile_preserves_all_eight_raw_flags_in_public_json(monkeypatch, tmp_path, mode):
    attributes: dict[str, Any] = {key: bool(index % 2) for index, key in enumerate(FIELDS)}
    if mode == "inverse":
        attributes = {key: not value for key, value in attributes.items()}
    elif mode == "null":
        attributes = dict.fromkeys(FIELDS)
    elif mode in {"missing", "foreign_nested"}:
        attributes = {}
    payload = {"id": 11, "username": "own-user", "state": "active", **attributes}
    if mode == "foreign_nested":
        payload["other_object"] = dict.fromkeys(FIELDS, True)
    calls = []

    def get(_host, _port, path, _timeout, **_kwargs):
        calls.append(path)
        return 200, payload, {}, None

    monkeypatch.setattr(actions, "_api_get_json", get)
    ctx = SimpleNamespace(
        host="127.0.0.1",
        port=80,
        args=SimpleNamespace(timeout=1),
        credential=SimpleNamespace(token="owned-qa-token"),
        lifecycle_state=actions.GitLabLifecycleState(),
    )
    result = actions.authenticate_gitlab(ctx, {"version": "18.4.0", "https": False}, {"project_filters": []})
    public = AuditRecord.from_mapping(result, module="gitlab").to_dict()
    file = tmp_path / "result.json"
    file.write_text(json.dumps(public))
    saved = json.loads(file.read_text())
    assert saved["token_user"] == payload
    for field in FIELDS:
        assert (field in saved["token_user"]) is (field in attributes)
        if field in attributes:
            assert saved["token_user"][field] is attributes[field]
    assert saved["token_valid"] is True and saved["token_capability"] == "identity"
    assert not saved.get("token_access")
    assert calls == ["/api/v4/user"]
    assert "\x1b" not in file.read_text() and "object at" not in file.read_text()


@pytest.mark.parametrize("case", ["rejected", "unavailable", "not_requested"])
def test_no_verified_profile_does_not_create_false_profile_flags(monkeypatch, case):
    calls = []

    def get(_host, _port, path, _timeout, **_kwargs):
        calls.append(path)
        return (
            (401 if case == "rejected" else 503),
            {"message": "401 Unauthorized" if case == "rejected" else "unavailable"},
            {},
            None,
        )

    monkeypatch.setattr(actions, "_api_get_json", get)
    ctx = SimpleNamespace(
        host="127.0.0.1",
        port=80,
        args=SimpleNamespace(timeout=1),
        credential=SimpleNamespace(token=None if case == "not_requested" else "candidate"),
        lifecycle_state=actions.GitLabLifecycleState(),
    )
    prior = {"version": "18.4.0", "https": False, "token_user": None, "token_valid": None}
    public = AuditRecord.from_mapping(
        actions.authenticate_gitlab(ctx, prior, {"project_filters": []}), module="gitlab"
    ).to_dict()
    assert public["token_user"] is None
    assert public["token_valid"] is (False if case == "rejected" else None)
    assert len(calls) == int(case != "not_requested")
