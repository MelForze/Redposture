"""Capability fields keep independent positive, negative and unknown evidence."""

import importlib

import pytest

BOOLEAN_FIELDS = [
    ("postgres", "_caps_suffix", "superuser", "superuser"),
    ("postgres", "_caps_suffix", "can_execute_commands", "rce"),
    ("postgres", "_caps_suffix", "can_read_tables", "read"),
    ("clickhouse", "_caps_suffix", "read_capability", "read"),
    ("clickhouse", "_caps_suffix", "execute_capability", "rce"),
    ("clickhouse", "_caps_suffix", "admin_capability", "admin"),
    ("proxmox", "_caps_suffix", "cap_read", "read"),
    ("proxmox", "_caps_suffix", "cap_modify", "modify"),
    ("proxmox", "_caps_suffix", "cap_adduser", "adduser"),
    ("proxmox", "_caps_suffix", "cap_backup", "backup"),
    ("zookeeper", "_znode_caps_suffix", "can_create_znode", "create"),
    ("zookeeper", "_znode_caps_suffix", "can_delete_znode", "delete"),
]


@pytest.mark.parametrize("module,helper,field,label", BOOLEAN_FIELDS)
@pytest.mark.parametrize("value", [True, False, None, 0, 1, "True", "False"])
def test_boolean_capability_never_coerces_unknown_or_other_scalar(module, helper, field, label, value):
    actions = importlib.import_module(f"redposture_core.modules.{module}.actions")
    text = getattr(actions, helper)({field: value}).casefold()
    expected = "true" if value is True else "false" if value is False else "unknown"
    assert f"({label}:{expected})" in text


@pytest.mark.parametrize("module,helper,field,label", BOOLEAN_FIELDS)
def test_capability_does_not_borrow_a_neighboring_permission(module, helper, field, label):
    actions = importlib.import_module(f"redposture_core.modules.{module}.actions")
    others = {
        other: True
        for owner, renderer, other, _ in BOOLEAN_FIELDS
        if owner == module and renderer == helper and other != field
    }
    text = getattr(actions, helper)({**others, field: None}).casefold()
    assert f"({label}:unknown)" in text


@pytest.mark.parametrize("resource", ["Indices", "Write", "Delete", "Documents", "Cluster", "Nodes", "Users"])
@pytest.mark.parametrize("state", ["allowed", "denied", "unknown", None])
def test_elastic_resource_access_is_independent_of_other_resources(resource, state):
    from redposture_core.modules.elastic.actions import _credential_resource_text

    record = {
        f"credential_{name.lower()}_access": "allowed"
        for name in ["Indices", "Write", "Delete", "Documents", "Cluster", "Nodes", "Users"]
    }
    record[f"credential_{resource.lower()}_access"] = state
    value = _credential_resource_text(record, resource)
    if state == "allowed":
        assert value == ("Read" if resource == "Documents" else "Allowed")
    else:
        assert value == ("Access Denied" if state == "denied" else "Unknown")


@pytest.mark.parametrize(
    "resource,field",
    [("Indices", "credential_indices_count"), ("Nodes", "credential_nodes_count"), ("Users", "credential_users_count")],
)
@pytest.mark.parametrize("count", [0, 7, None, True, False, -1, "7"])
def test_elastic_count_is_not_a_permission_or_an_unknown_zero(resource, field, count):
    from redposture_core.modules.elastic.actions import _credential_resource_text

    record = {f"credential_{resource.lower()}_access": "allowed", field: count}
    value = _credential_resource_text(record, resource, count_field=field)
    assert value == (str(count) if type(count) is int and count >= 0 else "Allowed")
    record[f"credential_{resource.lower()}_access"] = "unknown"
    assert _credential_resource_text(record, resource, count_field=field) == "Unknown"


def test_keeper_uses_the_same_zookeeper_proof_renderers():
    from redposture_core.modules.keeper import actions as keeper
    from redposture_core.modules.zookeeper import actions as zookeeper

    assert keeper._format_znode_capability_records is zookeeper._format_znode_capability_records
