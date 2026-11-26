"""Actual admin-resource configuration projection, separate from actor grants."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.modules.keycloak import actions
from tests.test_keycloak_native_state_evidence import collect, response


@pytest.mark.parametrize("mode", ["normal", "inverse", "missing", "malformed", "clipped"])
def test_actual_settings_rows_keep_typed_flags_and_local_endpoint_counts(monkeypatch, tmp_path, mode):
    realm: dict[str, Any] = {"realm": "qa", "bruteForceProtected": True, "registrationAllowed": False}
    client: dict[str, Any] = {
        "clientId": "own-client",
        "directAccessGrantsEnabled": True,
        "implicitFlowEnabled": False,
        "redirectUris": ["https://qa.invalid/cb"],
        "webOrigins": ["https://qa.invalid"],
    }
    expected_flags: tuple[Any, Any] = (True, False)
    expected_count: int | None = 1
    clipped = False
    if mode == "inverse":
        realm.update(bruteForceProtected=False, registrationAllowed=True)
        client.update(directAccessGrantsEnabled=False, implicitFlowEnabled=True, redirectUris=[], webOrigins=[])
        expected_flags, expected_count = (False, True), 0
    elif mode == "missing":
        realm, client = {"realm": "qa"}, {"clientId": "own-client"}
        expected_flags, expected_count = (None, None), None
    elif mode == "malformed":
        realm.update(bruteForceProtected="false", registrationAllowed=0)
        client.update(directAccessGrantsEnabled="true", implicitFlowEnabled=1, redirectUris=[1], webOrigins="*")
        expected_flags, expected_count = (None, None), None
    elif mode == "clipped":
        client.update(
            redirectUris=["https://qa.invalid/" + "x" * 600] * 25, webOrigins=["https://qa.invalid/" + "x" * 600] * 25
        )
        expected_count, clipped = 25, True
    result = collect(monkeypatch, detail=response(realm), clients=response([client]))
    public = AuditRecord.from_mapping(result, module="keycloak").to_dict()
    file = tmp_path / "result.json"
    file.write_text(json.dumps(public))
    saved = json.loads(file.read_text())
    config = saved["realm_settings"][0]
    own = saved["client_settings"][0]
    assert config["realm"] == own["realm"] == "qa" and own["client_id"] == "own-client"
    assert config["brute_force_protected"] is expected_flags[0]
    assert config["registration_allowed"] is expected_flags[1]
    assert own["direct_access_grants"] is expected_flags[0]
    assert own["implicit_flow"] is expected_flags[1]
    for count_field in ("redirect_uri_count", "web_origin_count"):
        if expected_count is None:
            assert own[count_field] is None
        else:
            assert type(own[count_field]) is int and own[count_field] == expected_count
    assert own["redirects_truncated"] is own["origins_truncated"] is clipped
    assert len(own["redirect_uris"]) <= 20 and len(own["web_origins"]) <= 20
    assert saved.get("provided_credentials_ok") is not True
    assert "\x1b" not in file.read_text() and "object at" not in file.read_text()


@pytest.mark.parametrize("case", ["denied", "foreign_realm", "not_requested"])
def test_absent_settings_rows_are_not_synthetic_false_config(monkeypatch, case):
    if case == "not_requested":
        monkeypatch.setattr(actions, "_client", lambda _ctx: pytest.fail("unrequested admin read"))
        result = actions.data_record(SimpleNamespace(args=SimpleNamespace()), {"api_endpoint": "http://qa.invalid"})
    else:
        result = collect(
            monkeypatch,
            detail=response({}, 403)
            if case == "denied"
            else response({"realm": "foreign", "bruteForceProtected": False}),
            clients=response([], 403) if case == "denied" else response([]),
        )
    public = AuditRecord.from_mapping(result, module="keycloak").to_dict()
    assert not public.get("realm_settings") and not public.get("client_settings")
