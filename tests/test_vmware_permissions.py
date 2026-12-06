"""Acceptance tests for read-only, local VMware permission export review."""

from __future__ import annotations

import json
from copy import deepcopy

import pytest

from redposture_core.cli import main


def _run_review(tmp_path, capsys, inventory, permissions, *, output_format="json"):
    inventory_file = tmp_path / "inventory.json"
    permissions_file = tmp_path / "permissions.json"
    inventory_file.write_text(json.dumps(inventory), encoding="utf-8")
    permissions_file.write_text(json.dumps(permissions), encoding="utf-8")
    status = main(
        [
            "vmware",
            "--inventory-file",
            str(inventory_file),
            "--permissions-file",
            str(permissions_file),
            "-f",
            output_format,
            "--no-color",
        ]
    )
    captured = capsys.readouterr()
    return status, captured


def test_nsx_permissions_preserve_path_scope_source_and_staleness(tmp_path, capsys):
    inventory = [{"asset": "nsx-lab", "product": "vmware.nsx", "version": "4.2.4"}]
    first = {
        "resource_type": "RoleBinding",
        "name": "reviewers",
        "type": "remote_group",
        "identity_source_type": "LDAP",
        "identity_source_id": "office",
        "read_roles_for_paths": True,
        "roles_for_paths": [
            {"path": "/orgs/default/projects/sandbox", "roles": [{"role": "auditor"}, {"role": "auditor"}]},
            {"path": "/orgs/default/projects/other", "roles": [{"role": "network_operator"}]},
        ],
        "roles": [{"role": "enterprise_admin"}],
        "stale": "UNKNOWN",
        "_create_user": "must-not-appear",
    }
    second = {
        "resource_type": "RoleBinding",
        "name": "service",
        "type": "principal_identity",
        "read_roles_for_paths": False,
        "roles": [{"role": "auditor"}],
        "roles_for_paths": [{"path": "/", "roles": [{"role": "enterprise_admin"}]}],
        "stale": "TRUE",
    }
    permissions = {
        "asset": "nsx-lab",
        "product": "vmware.nsx",
        "role_bindings": {"results": [first, second], "result_count": 4, "cursor": "opaque-page-token"},
    }
    status, captured = _run_review(tmp_path, capsys, inventory, permissions)
    assert status == 0 and not captured.err
    review = json.loads(captured.out)["permission_review"]
    assert (review["list_coverage"], review["reported_total"]) == ("partial", 4)
    group, service = review["bindings"]
    assert group == {
        "binding_id": None,
        "principal": "reviewers",
        "principal_type": "remote_group",
        "identity_source_id": "office",
        "identity_source_type": "LDAP",
        "stale": "UNKNOWN",
        "status": "reported",
        "role_source": "roles_for_paths",
        "assignments": [
            {"path": "/orgs/default/projects/other", "role": "network_operator"},
            {"path": "/orgs/default/projects/sandbox", "role": "auditor"},
        ],
    }
    assert service["stale"] == "TRUE" and service["role_source"] == "roles"
    assert service["assignments"] == [{"path": None, "role": "auditor"}]
    outputs = [captured.out]
    status, captured = _run_review(tmp_path, capsys, inventory, permissions, output_format="txt")
    assert status == 0 and not captured.err
    assert "List coverage\tpartial" in captured.out
    assert "service\tprincipal_identity\t—\tTRUE\t—\tauditor\troles\treported" in captured.out
    outputs.append(captured.out)
    for output in outputs:
        assert all(
            value not in output for value in ("\x1b", "enterprise_admin", "opaque-page-token", "must-not-appear")
        )


@pytest.mark.parametrize(
    "role_fields,status,source,assignments",
    [
        ({}, "roles_unreported", None, []),
        ({"roles": []}, "empty_role_list", "roles", []),
        ({"roles": [], "roles_for_paths": []}, "role_source_ambiguous", None, []),
        ({"roles": [{"role": "auditor"}], "read_roles_for_paths": True}, "roles_unreported", None, []),
        (
            {"roles_for_paths": [{"path": "/", "roles": [{"role": "auditor"}]}]},
            "reported",
            "roles_for_paths",
            [{"path": "/", "role": "auditor"}],
        ),
    ],
)
def test_nsx_permissions_separate_empty_ambiguous_and_unreported_roles(
    tmp_path, capsys, role_fields, status, source, assignments
):
    inventory = [{"asset": "nsx-lab", "product": "vmware.nsx"}]
    binding = {"resource_type": "RoleBinding", "name": "audit", "type": "local_user", **role_fields}
    permissions = {
        "asset": "nsx-lab",
        "product": "vmware.nsx",
        "role_bindings": {"results": [binding], "result_count": 1},
    }
    exit_code, captured = _run_review(tmp_path, capsys, inventory, permissions)
    assert exit_code == 0 and not captured.err
    review = json.loads(captured.out)["permission_review"]
    assert review["list_coverage"] == "complete"
    row = review["bindings"][0]
    assert (row["status"], row["role_source"], row["assignments"]) == (status, source, assignments)


@pytest.mark.parametrize(
    "patch,match",
    [
        ({"result_count": 0}, "result_count"),
        ({"cursor": False}, "cursor must be text"),
        ({"read_roles_for_paths": "true"}, "must be a boolean"),
        ({"roles_for_paths": [{"path": "missing-slash", "roles": []}]}, "path must start with /"),
        ({"roles": [{"role": "some invalid role"}]}, "invalid NSX role ID"),
        ({"name": "bad\x1b[0m"}, "NSX principal must be printable"),
    ],
)
def test_nsx_permissions_invalid_export_fails_without_publishing_report(tmp_path, capsys, patch, match):
    inventory = [{"asset": "nsx-lab", "product": "vmware.nsx"}]
    binding = {"resource_type": "RoleBinding", "name": "audit", "type": "local_user"}
    role_bindings = {"results": [binding]}
    if patch.keys() & {"result_count", "cursor"}:
        role_bindings.update(patch)
    else:
        binding.update(patch)
    permissions = {"asset": "nsx-lab", "product": "vmware.nsx", "role_bindings": role_bindings}
    code, captured = _run_review(tmp_path, capsys, inventory, permissions)
    assert code == 2 and not captured.out and match in captured.err and "\x1b" not in captured.err


def test_nsx_permissions_require_matching_asset_and_mark_list_without_total_unknown(tmp_path, capsys):
    inventory = [{"asset": "nsx-lab", "product": "vmware.nsx"}]
    permissions = {"asset": "other", "product": "vmware.nsx", "role_bindings": {"results": []}}
    code, captured = _run_review(tmp_path, capsys, inventory, permissions)
    assert code == 2 and not captured.out and "match an NSX asset" in captured.err
    permissions["asset"] = "nsx-lab"
    code, captured = _run_review(tmp_path, capsys, inventory, permissions)
    assert code == 0 and not captured.err
    review = json.loads(captured.out)["permission_review"]
    assert review["list_coverage"] == "unknown" and review["bindings"] == []


def test_nsx_permissions_marks_count_gap_partial_and_rejects_duplicate_ids(tmp_path, capsys):
    inventory = [{"asset": "nsx-lab", "product": "vmware.nsx"}]
    binding = {"resource_type": "RoleBinding", "name": "audit", "type": "local_user", "id": "binding-1"}
    permissions = {
        "asset": "nsx-lab",
        "product": "vmware.nsx",
        "role_bindings": {"results": [binding], "result_count": 2},
    }
    code, captured = _run_review(tmp_path, capsys, inventory, permissions)
    assert code == 0 and json.loads(captured.out)["permission_review"]["list_coverage"] == "partial"
    permissions["role_bindings"] = {"results": [binding, binding], "result_count": 2}
    code, captured = _run_review(tmp_path, capsys, inventory, permissions)
    assert code == 2 and not captured.out and "duplicate binding ID" in captured.err


def test_permission_export_resolves_roles_deduplicates_and_preserves_missing_privileges(tmp_path, capsys):
    inventory = [
        {"asset": "vc-a", "product": "vmware.vcenter_server", "version": "8.0.3", "build": "123"},
        {"asset": "host-a", "product": "vmware.esxi", "version": "8.0.3", "build": "456"},
    ]
    assignment = {
        "entity": {"type": "Folder", "value": "group-v1"},
        "principal": "DOMAIN\\audit-reader",
        "group": True,
        "roleId": 21,
        "propagate": True,
    }
    permissions = {
        "asset": "vc-a",
        "product": "vmware.vcenter_server",
        "permissions": [
            assignment,
            assignment,
            {**assignment, "entity": {"type": "Datacenter", "value": "dc-1"}, "roleId": 77},
        ],
        "roles": [
            {"roleId": 21, "name": "Read only", "system": True, "privilege": ["System.View"]},
            {"roleId": 77, "name": "Partial export", "system": False},
        ],
    }

    status, captured = _run_review(tmp_path, capsys, inventory, permissions)

    assert status == 0
    report = json.loads(captured.out)["permission_review"]
    assert report["asset"] == "vc-a"
    assert report["product"] == "vmware.vcenter_server"
    assert report["source"] == "local_permissions_file"
    assert len(report["assignments"]) == 2
    by_role = {row["roleId"]: row for row in report["assignments"]}
    assert by_role[21] == {**assignment, "status": "role_resolved"}
    assert by_role[77]["status"] == "role_resolved"
    assert "role" not in by_role[77]
    assert report["roles"] == [
        {"roleId": 21, "name": "Read only", "system": True, "privilege": ["System.View"]},
        {"roleId": 77, "name": "Partial export", "system": False, "privilege": None},
    ]


def test_unknown_and_missing_roles_are_never_reported_as_denied(tmp_path, capsys):
    inventory = [{"asset": "host-a", "product": "vmware.esxi"}]
    permissions = {
        "asset": "host-a",
        "product": "vmware.esxi",
        "permissions": [
            {
                "entity": {"type": "Folder", "value": "group-v1"},
                "principal": "user-a",
                "group": False,
                "roleId": 404,
                "propagate": False,
            },
            {
                "entity": {"type": "Folder", "value": "group-v2"},
                "principal": "user-b",
                "group": False,
                "roleId": 405,
                "propagate": False,
            },
        ],
        "roles": [{"roleId": 404, "name": "Read only", "system": True}],
    }

    status, captured = _run_review(tmp_path, capsys, inventory, permissions)

    assert status == 0
    report = json.loads(captured.out)["permission_review"]
    assert [row["status"] for row in report["assignments"]] == ["role_resolved", "role_unknown"]
    assert all("denied" not in row["status"] for row in report["assignments"])


def test_role_definition_conflict_omits_role_and_marks_assignments(tmp_path, capsys):
    inventory = [{"asset": "vc-a", "product": "vmware.vcenter_server"}]
    assignment = {
        "entity": {"type": "Folder", "value": "group-v1"},
        "principal": "user-a",
        "group": False,
        "roleId": 8,
        "propagate": True,
    }
    permissions = {
        "asset": "vc-a",
        "product": "vmware.vcenter_server",
        "permissions": [assignment],
        "roles": [
            {"roleId": 8, "name": "Read only", "system": True},
            {"roleId": 8, "name": "Administrator", "system": False, "privilege": ["System.*"]},
        ],
    }

    status, captured = _run_review(tmp_path, capsys, inventory, permissions)

    assert status == 0
    report = json.loads(captured.out)["permission_review"]
    assert report["roles"] == []
    assert report["conflicting_role_ids"] == [8]
    assert report["assignments"][0]["status"] == "role_conflicting"


def test_conflicting_assignments_keep_each_distinct_evidence_row(tmp_path, capsys):
    inventory = [{"asset": "vc-a", "product": "vmware.vcenter_server"}]
    base = {
        "entity": {"type": "Folder", "value": "group-v1"},
        "principal": "user-a",
        "group": False,
        "roleId": 8,
        "propagate": True,
    }
    permissions = {
        "asset": "vc-a",
        "product": "vmware.vcenter_server",
        "permissions": [base, {**base, "roleId": 9}, {**base, "propagate": False}],
        "roles": [
            {"roleId": 8, "name": "Read only", "system": True},
            {"roleId": 9, "name": "Power user", "system": False},
        ],
    }

    status, captured = _run_review(tmp_path, capsys, inventory, permissions)

    assert status == 0
    rows = json.loads(captured.out)["permission_review"]["assignments"]
    assert len(rows) == 3
    assert all(row["status"] == "assignment_conflicting" for row in rows)
    assert {row["roleId"] for row in rows} == {8, 9}
    assert {row["propagate"] for row in rows} == {True, False}


@pytest.mark.parametrize(
    "change",
    [
        {"roleId": True},
        {"roleId": 2**31},
        {"roleId": -(2**31) - 1},
        {"group": 1},
        {"propagate": "true"},
        {"entity": {"type": "Folder"}},
        {"principal": 7},
    ],
)
def test_invalid_permission_assignment_is_rejected_without_report(tmp_path, capsys, change):
    base = {
        "entity": {"type": "Folder", "value": "group-v1"},
        "principal": "user-a",
        "group": False,
        "roleId": 8,
        "propagate": True,
    }
    permission = {
        "asset": "vc-a",
        "product": "vmware.vcenter_server",
        "permissions": [{**base, **change}],
        "roles": [],
    }
    status, captured = _run_review(
        tmp_path,
        capsys,
        [{"asset": "vc-a", "product": "vmware.vcenter_server"}],
        permission,
    )

    assert status == 2
    assert not captured.out
    assert "[error]" in captured.err


@pytest.mark.parametrize(
    "inventory,asset,product",
    [
        ([{"asset": "vc-a", "product": "vmware.vcenter_server"}], "vc-b", "vmware.vcenter_server"),
        ([{"asset": "vc-a", "product": "vmware.esxi"}], "vc-a", "vmware.vcenter_server"),
        ([{"asset": "vc-a", "product": "vmware.cloud_foundation"}], "vc-a", "vmware.cloud_foundation"),
    ],
)
def test_permission_file_must_match_supported_inventory_identity(tmp_path, capsys, inventory, asset, product):
    permissions = {"asset": asset, "product": product, "permissions": [], "roles": []}
    status, captured = _run_review(tmp_path, capsys, inventory, permissions)

    assert status == 2
    assert not captured.out
    assert "[error]" in captured.err


def test_permission_roles_and_assignments_must_be_typed_arrays(tmp_path, capsys):
    inventory = [{"asset": "vc-a", "product": "vmware.vcenter_server"}]
    for permissions in (
        {"asset": "vc-a", "product": "vmware.vcenter_server", "permissions": {}, "roles": []},
        {"asset": "vc-a", "product": "vmware.vcenter_server", "permissions": [], "roles": {}},
    ):
        status, captured = _run_review(tmp_path, capsys, inventory, permissions)
        assert status == 2
        assert not captured.out
        assert "[error]" in captured.err


@pytest.mark.parametrize(
    "role",
    [
        {"roleId": True, "name": "Reader", "system": False},
        {"roleId": 2**31, "name": "Reader", "system": False},
        {"roleId": 1, "name": 7, "system": False},
        {"roleId": 1, "name": "Reader", "system": 0},
        {"roleId": 1, "name": "Reader", "system": False, "privilege": "System.View"},
    ],
)
def test_invalid_role_definition_is_rejected_without_report(tmp_path, capsys, role):
    permissions = {"asset": "vc-a", "product": "vmware.vcenter_server", "permissions": [], "roles": [role]}
    status, captured = _run_review(
        tmp_path,
        capsys,
        [{"asset": "vc-a", "product": "vmware.vcenter_server"}],
        permissions,
    )

    assert status == 2
    assert not captured.out
    assert "[error]" in captured.err


def test_plain_output_preserves_entity_kind_conflicts_and_unknown_privileges(tmp_path, capsys):
    inventory = tmp_path / "inventory.json"
    inventory.write_text('[{"asset":"lab","product":"vmware.esxi"}]')
    source = tmp_path / "permissions.json"
    row = {
        "entity": {"type": "Folder", "value": "folder-1"},
        "principal": "same-id",
        "group": False,
        "roleId": 17,
        "propagate": False,
    }
    source.write_text(
        json.dumps(
            {
                "asset": "lab",
                "product": "vmware.esxi",
                "permissions": [row, {**row, "group": True, "roleId": 18, "propagate": True}],
                "roles": [
                    {"roleId": 17, "name": "Conflicting A", "system": False},
                    {"roleId": 17, "name": "Conflicting B", "system": False},
                    {"roleId": 18, "name": "Partial role", "system": False},
                ],
            }
        )
    )
    output = tmp_path / "report.txt"
    assert (
        main(
            [
                "vmware",
                "--inventory-file",
                str(inventory),
                "--permissions-file",
                str(source),
                "--no-color",
                "-o",
                str(output),
            ]
        )
        == 0
    )
    report = output.read_text()
    assert "\x1b" not in report
    assert "Folder\tfolder-1\tsame-id\tuser\t17\tfalse\trole_conflicting" in report
    assert "Folder\tfolder-1\tsame-id\tgroup\t18\ttrue\trole_resolved" in report
    assert "18\tPartial role\tfalse\tunknown" in report
    assert "Conflicting role IDs\t17" in report
    assert not capsys.readouterr().out


@pytest.fixture
def effective_export():
    folder = {"type": "Folder", "value": "group-v1"}
    vm = {"type": "VirtualMachine", "value": "vm-1"}
    return {
        "asset": "vc-a",
        "product": "vmware.vcenter_server",
        "permissions": [],
        "roles": [],
        "effective_privileges": {
            "userName": "audit@example.invalid",
            "entities": [folder, vm, folder],
            "privId": ["System.Read", "System.View"],
            "results": [
                {
                    "entity": folder,
                    "privAvailability": [
                        {"privId": "System.Read", "isGranted": True},
                        {"privId": "System.Read", "isGranted": True},
                        {"privId": "System.View", "isGranted": False},
                    ],
                },
                {
                    "entity": vm,
                    "privAvailability": [
                        {"privId": "System.Read", "isGranted": True},
                        {"privId": "System.Read", "isGranted": False},
                    ],
                },
            ],
        },
    }


def test_saved_effective_privileges_preserve_user_entity_and_missing_evidence(tmp_path, capsys, effective_export):
    inventory = [{"asset": "vc-a", "product": "vmware.vcenter_server"}]
    status, captured = _run_review(tmp_path, capsys, inventory, effective_export)
    assert status == 0
    review = json.loads(captured.out)["permission_review"]
    assert review["assignments"] == []
    evidence = review["effective_privileges"]
    assert evidence["source"] == "saved_has_user_privilege_on_entities"
    assert evidence["userName"] == "audit@example.invalid"
    assert evidence["requested_checks"] == 4
    assert evidence["unreported_checks"] == 1
    assert {(row["entity"]["value"], row["privId"]): row["status"] for row in evidence["observations"]} == {
        ("group-v1", "System.Read"): "reported_granted",
        ("group-v1", "System.View"): "reported_not_granted",
        ("vm-1", "System.Read"): "conflicting",
    }
    assert (
        main(
            [
                "vmware",
                "--inventory-file",
                str(tmp_path / "inventory.json"),
                "--permissions-file",
                str(tmp_path / "permissions.json"),
                "--no-color",
            ]
        )
        == 0
    )
    plain = capsys.readouterr().out
    assert "Unreported checks\t1 of 4" in plain
    assert "VirtualMachine\tvm-1\tSystem.Read\tconflicting" in plain
    assert "\x1b" not in plain


@pytest.mark.parametrize(
    "fault,reason",
    [
        ("product", "require vCenter Server"),
        ("entity-type", "managed entity types"),
        ("different-entity", "match a requested entity"),
        ("different-privilege", "match a requested privilege"),
        ("integer-verdict", "isGranted must be a boolean"),
        ("missing-user", "userName is required"),
    ],
)
def test_effective_privileges_reject_mismatched_or_ambiguous_evidence(
    tmp_path, capsys, effective_export, fault, reason
):
    evidence = effective_export["effective_privileges"]
    if fault == "product":
        effective_export["product"] = "vmware.esxi"
    elif fault == "entity-type":
        evidence["entities"][0]["type"] = "AuthorizationManager"
    elif fault == "different-entity":
        result = deepcopy(evidence["results"][0])
        result["entity"]["value"] = "group-another"
        evidence["results"][0] = result
    elif fault == "different-privilege":
        evidence["results"][0]["privAvailability"][0]["privId"] = "System.Other"
    elif fault == "integer-verdict":
        evidence["results"][0]["privAvailability"][0]["isGranted"] = 1
    else:
        evidence["userName"] = ""
    inventory = [{"asset": effective_export["asset"], "product": effective_export["product"]}]
    status, captured = _run_review(tmp_path, capsys, inventory, effective_export)
    assert status == 2
    assert not captured.out and reason in captured.err


def test_effective_privilege_results_can_be_empty_and_remain_unreported(tmp_path, capsys, effective_export):
    effective_export["effective_privileges"]["results"] = []
    status, captured = _run_review(
        tmp_path, capsys, [{"asset": "vc-a", "product": "vmware.vcenter_server"}], effective_export
    )
    assert status == 0
    evidence = json.loads(captured.out)["permission_review"]["effective_privileges"]
    assert evidence["requested_checks"] == evidence["unreported_checks"] == 4
    assert evidence["observations"] == []
