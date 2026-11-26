"""Create-user requires both realm and group ACLs, not either root hint."""

from __future__ import annotations

import json

import pytest

from redposture_core.modules.proxmox import actions


@pytest.mark.parametrize(
    "realm,group,expected",
    [
        (True, True, True),
        (True, False, False),
        (False, True, False),
        (False, False, False),
        (None, True, None),
        (True, None, None),
        (None, False, False),
        (False, None, False),
        (None, None, None),
    ],
)
@pytest.mark.parametrize("propagate", [0, 1])
def test_create_user_checks_both_effective_paths(realm, group, expected, propagate):
    calls = []

    def fetch(path):
        calls.append(path)
        scope = "/access/realm/pve" if "realm" in path else "/access/groups"
        allowed = realm if "realm" in path else group
        privilege = "Realm.AllocateUser" if "realm" in path else "User.Modify"
        if allowed is None:
            return 429, b'{"data":null}', None
        return 200, json.dumps({"data": {scope: {privilege: propagate} if allowed else {}}}).encode(), None

    value, reason = actions._create_user_permission_cap(fetch, None)
    assert value is expected
    assert len(calls) == 2
    assert any("path=%2Faccess%2Frealm%2Fpve" in call for call in calls)
    assert any("path=%2Faccess%2Fgroups" in call for call in calls)
    assert bool(reason) == (realm is None or group is None)


@pytest.mark.parametrize(
    "payload",
    [
        {"data": {"/": {"User.Modify": 1, "Realm.AllocateUser": 1}}},
        {"data": None},
        {"data": {"/access/groups": {"User.Modify": "true"}}},
    ],
)
def test_root_or_malformed_map_is_not_create_user_proof(payload):
    value, reason = actions._create_user_permission_cap(lambda _: (200, json.dumps(payload).encode(), None), None)
    assert value is None
    assert reason


def test_requested_realm_is_checked_and_no_mutation_is_sent():
    calls = []

    def fetch(path):
        calls.append(path)
        scope = "/access/realm/pam" if "realm" in path else "/access/groups"
        privilege = "Realm.AllocateUser" if "realm" in path else "User.Modify"
        return 200, json.dumps({"data": {scope: {privilege: 0}}}).encode(), None

    assert actions._create_user_permission_cap(fetch, "new-user@pam") == (True, None)
    assert len(calls) == 2 and "path=%2Faccess%2Frealm%2Fpam" in calls[0]


def test_invalid_user_has_no_permission_probe():
    def forbidden(_):
        pytest.fail("invalid target user must not reach the API")

    value, reason = actions._create_user_permission_cap(forbidden, "bad/user@pve")
    assert value is None and reason


@pytest.mark.parametrize(
    "privileges,expected",
    [
        (set(), False),
        ({"Datastore.Allocate"}, False),
        ({"Datastore.AllocateSpace"}, False),
        ({"Datastore.Allocate", "Datastore.AllocateSpace"}, False),
        ({"VM.Backup"}, True),
        ({"VM.Backup", "Datastore.AllocateSpace"}, True),
    ],
)
def test_storage_allocation_does_not_prove_vm_backup_privilege(privileges, expected):
    assert actions._derive_permission_caps(privileges)["backup"] is expected
