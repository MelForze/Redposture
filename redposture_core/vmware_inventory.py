"""Review VMware product and build information from local inventory exports."""

from __future__ import annotations

import argparse
import csv
import io
import json
import math
import os
import re
import stat
import sys
import tempfile
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, TextIO

_MAX_BYTES = 16 * 1024 * 1024
_FIELDS = {"asset", "product", "version", "build"}
_REQUIRED_FIELDS = {"asset", "product"}
_PRODUCT_ID = re.compile(r"vmware\.[a-z][a-z0-9]*(?:_[a-z0-9]+)*")
_CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
_VMSA_ID = re.compile(r"VMSA-[0-9]{4}-[0-9]{4}(?:\.[0-9]+)?")
_ADVISORY_FIELDS = {"product", "version", "build", "cve", "vmsa"}
_AdvisoryIndex = dict[tuple[str, str, str], set[tuple[str, str]]]
_PERMISSION_PRODUCTS = {"vmware.vcenter_server", "vmware.esxi"}
_PERMISSION_EXPORT_FIELDS = {"asset", "product", "permissions", "roles"}
_ASSIGNMENT_FIELDS = {"entity", "principal", "group", "roleId", "propagate"}
_ROLE_FIELDS = {"roleId", "name", "system"}
# The vendor privilege method falls back to root-folder permissions for
# non-ManagedEntity objects. Restrict imports to documented inventory types.
_EFFECTIVE_ENTITY_TYPES = {
    "ClusterComputeResource",
    "ComputeResource",
    "Datacenter",
    "Datastore",
    "DistributedVirtualPortgroup",
    "DistributedVirtualSwitch",
    "Folder",
    "HostSystem",
    "Network",
    "ResourcePool",
    "StoragePod",
    "VirtualApp",
    "VirtualMachine",
    "VmwareDistributedVirtualSwitch",
}
_PRODUCTS = frozenset(
    "vmware." + suffix
    for suffix in (
        "advanced_services",
        "antrea",
        "avi_load_balancer",
        "cloud_director",
        "cloud_foundation",
        "cloud_foundation_edge",
        "compliance_configuration_management",
        "data_services_manager",
        "esx",
        "esxi",
        "esxio",
        "fusion",
        "hcx",
        "hyperarmor",
        "live_recovery",
        "live_recovery_cloud",
        "nsx",
        "sddc_manager",
        "server",
        "tanzu_data_intelligence",
        "tanzu_data_lake",
        "tanzu_gemfire",
        "tanzu_greenplum",
        "tanzu_kubernetes_grid_integrated",
        "tanzu_mysql",
        "tanzu_platform",
        "tanzu_postgres",
        "tanzu_rabbitmq",
        "tanzu_spring",
        "tanzu_valkey",
        "tools",
        "vcf_automation",
        "vcf_operations",
        "vcf_operations_for_networks",
        "vcf_private_ai_services",
        "vcf_telco",
        "vcf_usage_meter",
        "vcenter_server",
        "vdefend",
        "vdefend_advanced_threat_prevention",
        "vdefend_distributed_firewall",
        "vdefend_gateway_firewall",
        "vsan",
        "vsphere",
        "vsphere_foundation",
        "vsphere_kubernetes_service",
        "vsphere_replication",
        "workstation",
    )
)
_ABOUT_PRODUCTS = {
    ("vpx", "VirtualCenter"): "vmware.vcenter_server",
    ("embeddedEsx", "HostAgent"): "vmware.esxi",
    ("esx", "HostAgent"): "vmware.esx",
    ("esxio", "HostAgent"): "vmware.esxio",
    ("gsx", "HostAgent"): "vmware.server",
}
_VSPHERE_HOSTS_FORMAT = "vsphere-hosts"
_HOST_PRODUCT_PROPERTY = "summary.config.product"
VMWARE_EXPORT_FORMATS = (
    "vsphere-about",
    _VSPHERE_HOSTS_FORMAT,
    "nsx-node-version",
    "sddc-manager",
    "vcf-system-release",
    "vcf-ops-version",
)


@dataclass(frozen=True)
class InventoryRow:
    asset: str
    product: str
    version: str | None
    build: str | None


@dataclass(frozen=True, order=True)
class _Assignment:
    entity_type: str
    entity_value: str
    principal: str
    group: bool
    role_id: int
    propagate: bool


@dataclass(frozen=True)
class _Role:
    name: str
    system: bool
    privileges: tuple[str, ...] | None


def _read_local_file(path: Path, *, label: str = "inventory") -> str:
    # Opening in nonblocking mode lets us reject FIFO inputs without waiting for a writer.
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode):
            raise ValueError(f"{label} must be a local regular file")
        if metadata.st_size > _MAX_BYTES:
            raise ValueError(f"{label} exceeds 16 MiB")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            raw = handle.read(_MAX_BYTES + 1)
    finally:
        os.close(fd)
    if len(raw) > _MAX_BYTES:
        raise ValueError(f"{label} exceeds 16 MiB")
    return raw.decode("utf-8-sig")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("JSON objects must have unique field names")
        result[name] = value
    return result


def _field(value: object, name: str, *, required: bool = False, trim: bool = True) -> str:
    if value is None and not required:
        return ""
    if not isinstance(value, str) or len(value) > 512 or (value and not value.isprintable()):
        raise ValueError(f"{name} must be printable text up to 512 characters")
    if required and not value.strip():
        raise ValueError(f"{name} is required")
    return value.strip() if trim else value


def _row(value: Any) -> InventoryRow:
    if not isinstance(value, dict) or not _REQUIRED_FIELDS <= value.keys() <= _FIELDS:
        raise ValueError("expected asset, product and optional version/build fields")
    asset = _field(value["asset"], "asset", required=True)
    product = _field(value["product"], "product", required=True)
    if not _PRODUCT_ID.fullmatch(product):
        raise ValueError("product must be a canonical vmware.<id>")
    return InventoryRow(
        asset, product, _field(value.get("version"), "version") or None, _field(value.get("build"), "build") or None
    )


def _version_number(value: object, name: str) -> str:
    if type(value) is not int or not 0 <= value < 2**31:
        raise ValueError(f"{name} must be a nonnegative 32-bit integer")
    return str(value)


def _about_info_row(value: dict[str, Any], asset: str, *, host_only: bool = False) -> InventoryRow:
    product_line = _field(value.get("productLineId"), "productLineId", required=True)
    api_type = _field(value.get("apiType"), "apiType", required=True)
    vendor = _field(value.get("vendor"), "vendor", required=True).casefold()
    product = _ABOUT_PRODUCTS.get((product_line, api_type))
    if vendor not in {"vmware", "vmware, inc."} or product is None or (host_only and api_type != "HostAgent"):
        raise ValueError("unsupported or inconsistent vSphere AboutInfo product identity")
    return _row({"asset": asset, "product": product, "version": value.get("version"), "build": value.get("build")})


def _saved_inventory_row(value: Any, input_format: str, asset: str | None) -> InventoryRow:
    if not isinstance(value, dict):
        raise ValueError(f"{input_format} must be a JSON object")
    asset = _field(asset, "asset", required=True)
    if input_format == "nsx-node-version":
        _field(value.get("node_version"), "node_version", required=True)
        version = _field(value.get("product_version"), "product_version", required=True)
        return InventoryRow(asset, "vmware.nsx", version, None)
    if input_format == "sddc-manager":
        identifiers = [_field(value.get(name), name) for name in ("id", "fqdn", "ipAddress")]
        if not any(identifiers):
            raise ValueError("SDDC Manager export must include an id, fqdn or ipAddress")
        version = _field(value.get("version"), "version", required=True)
        return InventoryRow(asset, "vmware.sddc_manager", version, None)
    if input_format == "vcf-system-release":
        if value.get("product") != "VCF" or not isinstance(value.get("bom"), list):
            raise ValueError("expected a VCF Release object with a bom array")
        _field(value.get("minCompatibleVcfVersion"), "minCompatibleVcfVersion", required=True)
        version = _field(value.get("version"), "version", required=True)
        # This release's BOM describes a version baseline, not installed component builds.
        return InventoryRow(asset, "vmware.cloud_foundation", version, None)
    if input_format == "vcf-ops-version":
        _field(value.get("releaseName"), "releaseName", required=True)
        parts = [_version_number(value.get(name), name) for name in ("major", "minor", "minorMinor")]
        if (patch := value.get("patch")) is not None:
            parts.append(_version_number(patch, "patch"))
        build = value.get("buildNumber")
        return InventoryRow(
            asset,
            "vmware.vcf_operations",
            ".".join(parts),
            None if build is None else _version_number(build, "buildNumber"),
        )

    return _about_info_row(value, asset)


def _parse_vsphere_hosts(raw: str, scope: str) -> tuple[list[InventoryRow], list[dict[str, str]]]:
    result = json.loads(raw, object_pairs_hook=_unique_object)
    if not isinstance(result, dict) or not isinstance(objects := result.get("objects"), list):
        raise ValueError("expected a vSphere RetrieveResult object with an objects array")
    token = result.get("token")
    if token is not None and not isinstance(token, str):
        raise ValueError("continuation token must be text")
    if token:
        raise ValueError(
            "saved RetrieveResult has a continuation token; import an export containing all collected objects"
        )

    rows = []
    unreported = []
    seen = set()
    for entry in objects:
        reference = entry.get("obj") if isinstance(entry, dict) else None
        if not isinstance(reference, dict):
            raise ValueError("expected a managed object reference for each property result")
        if _field(reference.get("type"), "managed object type", required=True) != "HostSystem":
            continue
        identifier = _field(reference.get("value"), "host reference", required=True)
        asset = _field(f"{scope}/{identifier}", "host asset", required=True)
        if asset in seen:
            raise ValueError("duplicate HostSystem reference in saved RetrieveResult")
        seen.add(asset)
        properties = entry.get("propSet", [])
        if not isinstance(properties, list) or any(not isinstance(item, dict) for item in properties):
            raise ValueError("expected a propSet array of property objects")
        values = [prop.get("val") for prop in properties if prop.get("name") == _HOST_PRODUCT_PROPERTY]
        if len(values) > 1:
            raise ValueError("duplicate summary.config.product in HostSystem properties")
        if not values or values[0] is None:
            unreported.append({"asset": asset, "status": "unreported_product"})
            continue
        value = values[0]
        try:
            if not isinstance(value, dict):
                raise ValueError("host product must be an AboutInfo object")
            rows.append(_about_info_row(value, asset, host_only=True))
        except ValueError:
            unreported.append({"asset": asset, "status": "unusable_product"})
    return rows, sorted(unreported, key=lambda entry: entry["asset"])


def _parse_inventory(raw: str, input_format: str, asset: str | None) -> list[InventoryRow]:
    if input_format == "csv":
        reader = csv.reader(io.StringIO(raw, newline=""), strict=True)
        header = next(reader, [])
        if len(header) != len(set(header)) or not _REQUIRED_FIELDS <= set(header) <= _FIELDS:
            raise ValueError("CSV header must contain asset, product and optional version/build")
        values: Any = []
        for number, columns in enumerate(reader, 2):
            if len(columns) != len(header):
                raise ValueError(f"CSV row {number} does not match the header")
            values.append(dict(zip(header, columns, strict=True)))
    else:
        values = json.loads(raw, object_pairs_hook=_unique_object)
    if input_format in VMWARE_EXPORT_FORMATS:
        return [_saved_inventory_row(values, input_format, asset)]
    if not isinstance(values, list):
        raise ValueError("expected a JSON array of inventory rows")
    rows = []
    for number, value in enumerate(values, 2 if input_format == "csv" else 1):
        try:
            rows.append(_row(value))
        except ValueError as exc:
            raise ValueError(f"inventory row {number}: {exc}") from exc
    return rows


def _report(rows: list[InventoryRow]) -> dict[str, Any]:
    product_rows: dict[tuple[str, str], list[InventoryRow]] = defaultdict(list)
    for row in set(rows):
        product_rows[row.asset, row.product].append(row)
    records = []
    for _key, group in sorted(product_rows.items()):
        versions = {row.version for row in group if row.version is not None}
        builds = {row.build for row in group if row.build is not None}
        conflict = len(versions) > 1 or len(builds) > 1
        for row in sorted(group, key=lambda item: (item.version or "", item.build or "")):
            status = "reported"
            if row.product not in _PRODUCTS:
                status = "unrecognized_product"
            elif conflict:
                status = "conflicting"
            elif row.version is None:
                status = "version_unknown"
            records.append({**asdict(row), "status": status, "conflicting": conflict})
    return {
        "schema_version": 1,
        "source": "local_inventory",
        "assets": len({row.asset for row in rows}),
        "duplicates_removed": len(rows) - len(records),
        "status_counts": dict(sorted(Counter(row["status"] for row in records).items())),
        "records": records,
    }


def _parse_advisories(raw: str) -> _AdvisoryIndex:
    entries = json.loads(raw, object_pairs_hook=_unique_object)
    if not isinstance(entries, list):
        raise ValueError("expected a JSON array of advisory rows")
    index: _AdvisoryIndex = defaultdict(set)
    for number, row in enumerate(entries, 1):
        try:
            if not isinstance(row, dict) or row.keys() != _ADVISORY_FIELDS:
                raise ValueError("expected product, version, build, cve and vmsa")
            product, version, build, cve, vmsa = (
                _field(row[name], name, required=True) for name in ("product", "version", "build", "cve", "vmsa")
            )
            if product not in _PRODUCTS:
                raise ValueError("unknown VMware product ID")
            if not _CVE_ID.fullmatch(cve) or not _VMSA_ID.fullmatch(vmsa):
                raise ValueError("expected canonical CVE and VMSA identifiers")
        except ValueError as exc:
            raise ValueError(f"advisory row {number}: {exc}") from exc
        index[product, version, build].add((cve, vmsa))
    return index


def _add_advisory_review(report: dict[str, Any], index: _AdvisoryIndex) -> None:
    matched_builds: set[tuple[str, str, str]] = set()
    for row in report["records"]:
        identity = (row["product"], row["version"], row["build"])
        if row["status"] == "unrecognized_product" or row["conflicting"] or not row["version"] or not row["build"]:
            row["advisory_status"] = "unknown"
        elif identity in index:
            row["advisory_status"] = "exact_match"
            matched_builds.add(identity)
        else:
            row["advisory_status"] = "no_exact_match"
    # Record the advisory set once per build even if many assets share it.
    report["advisory_review"] = {
        "source": "local_advisory_file",
        "matched_builds": [
            {
                "product": product,
                "version": version,
                "build": build,
                "references": [{"cve": cve, "vmsa": vmsa} for cve, vmsa in sorted(index[product, version, build])],
            }
            for product, version, build in sorted(matched_builds)
        ],
    }


def _role_id(value: object) -> int:
    if type(value) is not int or not -(2**31) <= value < 2**31:
        raise ValueError("roleId must be a signed 32-bit integer")
    return value


def _bool_field(value: object, name: str) -> bool:
    if type(value) is not bool:
        raise ValueError(f"{name} must be a boolean")
    return value


def _entity_reference(value: object) -> tuple[str, str]:
    if not isinstance(value, dict) or value.keys() != {"type", "value"}:
        raise ValueError("entity must contain type and value")
    return (
        _field(value["type"], "entity type", required=True, trim=False),
        _field(value["value"], "entity value", required=True, trim=False),
    )


def _effective_privileges(value: object) -> dict[str, Any]:
    if not isinstance(value, dict) or value.keys() != {"userName", "entities", "privId", "results"}:
        raise ValueError("effective privileges must contain userName, entities, privId and results")
    user = _field(value["userName"], "userName", required=True, trim=False)
    if not all(isinstance(value[key], list) for key in ("entities", "privId", "results")):
        raise ValueError("effective privilege entities, privId and results must be arrays")
    entities = {_entity_reference(entity) for entity in value["entities"]}
    privileges = {_field(privilege, "privId", required=True, trim=False) for privilege in value["privId"]}
    if not entities or not privileges:
        raise ValueError("effective privileges require at least one entity and one requested privilege")
    if any(entity_type not in _EFFECTIVE_ENTITY_TYPES for entity_type, _entity_id in entities):
        raise ValueError("effective privileges require supported vSphere managed entity types")

    evidence: dict[tuple[tuple[str, str], str], set[bool]] = defaultdict(set)
    for result in value["results"]:
        if not isinstance(result, dict) or result.keys() != {"entity", "privAvailability"}:
            raise ValueError("expected entity and privAvailability in each effective privilege result")
        entity = _entity_reference(result["entity"])
        if entity not in entities or not isinstance(result["privAvailability"], list):
            raise ValueError("effective privilege result must match a requested entity and contain an array")
        for availability in result["privAvailability"]:
            if not isinstance(availability, dict) or availability.keys() != {"privId", "isGranted"}:
                raise ValueError("expected privId and isGranted")
            privilege = _field(availability["privId"], "privId", required=True, trim=False)
            if privilege not in privileges:
                raise ValueError("effective privilege result must match a requested privilege")
            evidence[entity, privilege].add(_bool_field(availability["isGranted"], "isGranted"))

    observations = [
        {
            "entity": {"type": entity[0], "value": entity[1]},
            "privId": privilege,
            "status": "conflicting"
            if len(values) > 1
            else "reported_granted"
            if True in values
            else "reported_not_granted",
        }
        for (entity, privilege), values in sorted(evidence.items())
    ]
    requested = len(entities) * len(privileges)
    return {
        "source": "saved_has_user_privilege_on_entities",
        "userName": user,
        "requested_checks": requested,
        "unreported_checks": requested - len(observations),
        "observations": observations,
    }


def _nsx_role_ids(value: object) -> list[str]:
    if not isinstance(value, list):
        raise ValueError("NSX roles must be an array")
    roles = set()
    for item in value:
        role = _field(item.get("role") if isinstance(item, dict) else None, "NSX role ID", required=True, trim=False)
        if not re.fullmatch(r"[_a-z0-9-]+", role):
            raise ValueError("invalid NSX role ID")
        roles.add(role)
    return sorted(roles)


def _nsx_role_binding(value: object) -> dict[str, Any]:
    if not isinstance(value, dict) or value.get("resource_type") != "RoleBinding":
        raise ValueError("expected an NSX RoleBinding object")
    principal = _field(value.get("name"), "NSX principal", required=True, trim=False)
    principal_type = _field(value.get("type"), "NSX principal type", required=True, trim=False)
    stale = _field(value.get("stale"), "NSX stale status") or None
    if stale not in {None, "TRUE", "FALSE", "UNKNOWN"}:
        raise ValueError("invalid NSX stale status")
    selector = value.get("read_roles_for_paths")
    if "read_roles_for_paths" in value:
        selector = _bool_field(selector, "read_roles_for_paths")
    assignments: set[tuple[str | None, str]] = set()
    status = "roles_unreported"
    source = None
    # Only an explicit selector can resolve simultaneous old and new fields.
    if selector is None and "roles_for_paths" in value and "roles" in value:
        status = "role_source_ambiguous"
    elif selector is True or (selector is None and "roles_for_paths" in value):
        if "roles_for_paths" in value:
            source = "roles_for_paths"
            entries = value["roles_for_paths"]
            if not isinstance(entries, list):
                raise ValueError("roles_for_paths must be an array")
            for entry in entries:
                if not isinstance(entry, dict) or "path" not in entry:
                    raise ValueError("expected path in each NSX scoped role entry")
                path = (
                    _field(entry["path"], "NSX role path", required=True, trim=False)
                    if entry["path"] is not None
                    else None
                )
                if path is not None and not path.startswith("/"):
                    raise ValueError("NSX role path must start with /")
                assignments.update((path, role) for role in _nsx_role_ids(entry.get("roles")))
            status = "reported" if assignments else "empty_role_list"
    elif "roles" in value:
        source = "roles"
        assignments.update((None, role) for role in _nsx_role_ids(value["roles"]))
        status = "reported" if assignments else "empty_role_list"
    return {
        "binding_id": _field(value.get("id"), "NSX binding ID", trim=False) or None,
        "principal": principal,
        "principal_type": principal_type,
        "identity_source_id": _field(value.get("identity_source_id"), "NSX identity source ID", trim=False) or None,
        "identity_source_type": _field(value.get("identity_source_type"), "NSX identity source type") or None,
        "stale": stale,
        "status": status,
        "role_source": source,
        "assignments": [
            {"path": path, "role": role}
            for path, role in sorted(assignments, key=lambda assignment: (assignment[0] or "", assignment[1]))
        ],
    }


def _nsx_permissions_review(export: dict[str, Any], inventory_rows: list[InventoryRow]) -> dict[str, Any]:
    if export.keys() != {"asset", "product", "role_bindings"} or not isinstance(
        result := export["role_bindings"], dict
    ):
        raise ValueError("NSX permissions export must contain asset, product and a RoleBindingListResult object")
    asset = _field(export["asset"], "asset", required=True)
    if not any(row.asset == asset and row.product == "vmware.nsx" for row in inventory_rows):
        raise ValueError("NSX permissions export must match an NSX asset in the inventory")
    results = result.get("results")
    if not isinstance(results, list):
        raise ValueError("RoleBindingListResult results must be an array")
    cursor = result.get("cursor")
    if cursor is not None and not isinstance(cursor, str):
        raise ValueError("NSX cursor must be text")
    total = result.get("result_count")
    if "result_count" in result and (type(total) is not int or total < len(results)):
        raise ValueError("NSX result_count must be an integer at least as large as the saved results")
    bindings = []
    binding_ids = set()
    for number, binding in enumerate(results, 1):
        try:
            parsed = _nsx_role_binding(binding)
            binding_id = parsed["binding_id"]
            if binding_id is not None:
                if binding_id in binding_ids:
                    raise ValueError("duplicate binding ID")
                binding_ids.add(binding_id)
            bindings.append(parsed)
        except ValueError as exc:
            raise ValueError(f"NSX binding row {number}: {exc}") from exc
    coverage = "unknown"
    if cursor or (total is not None and total > len(bindings)):
        coverage = "partial"
    elif total is not None:
        coverage = "complete"
    return {
        "asset": asset,
        "product": "vmware.nsx",
        "source": "saved_nsx_role_bindings",
        "list_coverage": coverage,
        "reported_total": total,
        "bindings": bindings,
    }


def _permissions_review(raw: str, inventory_rows: list[InventoryRow]) -> dict[str, Any]:
    export = json.loads(raw, object_pairs_hook=_unique_object)
    if isinstance(export, dict) and export.get("product") == "vmware.nsx":
        return _nsx_permissions_review(export, inventory_rows)
    if not isinstance(export, dict) or not _PERMISSION_EXPORT_FIELDS <= export.keys() <= (
        _PERMISSION_EXPORT_FIELDS | {"effective_privileges"}
    ):
        raise ValueError("permissions export must contain asset, product, permissions and roles")
    asset = _field(export["asset"], "asset", required=True)
    product = _field(export["product"], "product", required=True)
    if product not in _PERMISSION_PRODUCTS or not any(
        asset == row.asset and product == row.product for row in inventory_rows
    ):
        raise ValueError("permissions export must match a vCenter Server or ESXi asset in the inventory")
    if not isinstance(export["permissions"], list) or not isinstance(export["roles"], list):
        raise ValueError("permissions and roles must be arrays")

    roles: dict[int, set[_Role]] = defaultdict(set)
    for number, role in enumerate(export["roles"], 1):
        try:
            if not isinstance(role, dict) or not _ROLE_FIELDS <= role.keys() <= _ROLE_FIELDS | {"privilege"}:
                raise ValueError("expected roleId, name, system and optional privilege")
            privileges = None
            if "privilege" in role:
                if not isinstance(role["privilege"], list):
                    raise ValueError("privilege must be an array")
                privileges = tuple(
                    sorted({_field(value, "privilege ID", required=True) for value in role["privilege"]})
                )
            roles[_role_id(role["roleId"])].add(
                _Role(
                    _field(role["name"], "role name", required=True, trim=False),
                    _bool_field(role["system"], "system"),
                    privileges,
                )
            )
        except ValueError as exc:
            raise ValueError(f"role row {number}: {exc}") from exc

    assignments: dict[tuple[str, str, str, bool], set[_Assignment]] = defaultdict(set)
    for number, permission in enumerate(export["permissions"], 1):
        try:
            if not isinstance(permission, dict) or permission.keys() != _ASSIGNMENT_FIELDS:
                raise ValueError("expected entity, principal, group, roleId and propagate")
            entity_type, entity_value = _entity_reference(permission["entity"])
            assignment = _Assignment(
                entity_type,
                entity_value,
                _field(permission["principal"], "principal", required=True, trim=False),
                _bool_field(permission["group"], "group"),
                _role_id(permission["roleId"]),
                _bool_field(permission["propagate"], "propagate"),
            )
        except ValueError as exc:
            raise ValueError(f"permission row {number}: {exc}") from exc
        key = (assignment.entity_type, assignment.entity_value, assignment.principal, assignment.group)
        assignments[key].add(assignment)

    rows = []
    for key in sorted(assignments):
        per_principal = assignments[key]
        for assignment in sorted(per_principal):
            role_id = assignment.role_id
            if len(per_principal) > 1:
                status = "assignment_conflicting"
            elif role_id not in roles:
                status = "role_unknown"
            elif len(roles[role_id]) != 1:
                status = "role_conflicting"
            else:
                status = "role_resolved"
            rows.append(
                {
                    "entity": {"type": assignment.entity_type, "value": assignment.entity_value},
                    "principal": assignment.principal,
                    "group": assignment.group,
                    "roleId": role_id,
                    "propagate": assignment.propagate,
                    "status": status,
                }
            )
    review: dict[str, Any] = {
        "asset": asset,
        "product": product,
        "source": "local_permissions_file",
        "assignments": rows,
        "roles": [
            {
                "roleId": role_id,
                "name": role.name,
                "system": role.system,
                "privilege": list(role.privileges) if role.privileges is not None else None,
            }
            for role_id, definitions in sorted(roles.items())
            if len(definitions) == 1
            for role in definitions
        ],
        "conflicting_role_ids": sorted(role_id for role_id, definitions in roles.items() if len(definitions) > 1),
    }
    if "effective_privileges" in export:
        if product != "vmware.vcenter_server":
            raise ValueError("saved effective privilege checks require vCenter Server")
        review["effective_privileges"] = _effective_privileges(export["effective_privileges"])
    return review


def _write_report(report: dict[str, Any], output_format: str, output: TextIO) -> None:
    if output_format == "json":
        json.dump(report, output, indent=2)
        output.write("\n")
        return
    output.write(f"VMware inventory ({report['assets']} assets, {len(report['records'])} records)\n")
    review = report.get("advisory_review")
    output.write("Asset\tProduct\tVersion\tBuild\tStatus" + ("\tAdvisory status" if review else "") + "\n")
    for row in report["records"]:
        status = row["status"]
        if status != "conflicting" and row["conflicting"]:
            status += ", conflicting"
        cells = [row["asset"], row["product"], row["version"] or "—", row["build"] or "—", status]
        if review:
            cells.append(row["advisory_status"])
        output.write("\t".join(cells) + "\n")
    if unreported_hosts := report.get("unreported_hosts"):
        output.write("\nHosts without usable product data\nAsset\tStatus\n")
        for row in unreported_hosts:
            output.write(f"{row['asset']}\t{row['status']}\n")
    if review:
        output.write("\nLocal advisory file exact matches\n")
        for entry in review["matched_builds"]:
            for reference in entry["references"]:
                output.write(
                    "\t".join((entry["product"], entry["version"], entry["build"], reference["cve"], reference["vmsa"]))
                    + "\n"
                )
    permissions = report.get("permission_review")
    if permissions is not None and permissions["product"] == "vmware.nsx":
        output.write(f"\nSaved NSX role bindings for {permissions['asset']}\n")
        output.write(f"List coverage\t{permissions['list_coverage']}\n")
        output.write("Principal\tKind\tIdentity source ID\tStale\tPath\tRole\tRole source\tStatus\n")
        for binding in permissions["bindings"]:
            for assignment in binding["assignments"] or [{"path": None, "role": None}]:
                output.write(
                    "\t".join(
                        (
                            binding["principal"],
                            binding["principal_type"],
                            binding["identity_source_id"] or "—",
                            binding["stale"] or "—",
                            assignment["path"] or "—",
                            assignment["role"] or "—",
                            binding["role_source"] or "—",
                            binding["status"],
                        )
                    )
                    + "\n"
                )
    elif permissions is not None:
        output.write(f"\nSaved vSphere permissions for {permissions['asset']} ({permissions['product']})\n")
        output.write("Entity type\tEntity ID\tPrincipal\tKind\tRole ID\tPropagate\tStatus\n")
        for row in permissions["assignments"]:
            output.write(
                "\t".join(
                    (
                        row["entity"]["type"],
                        row["entity"]["value"],
                        row["principal"],
                        "group" if row["group"] else "user",
                        str(row["roleId"]),
                        "true" if row["propagate"] else "false",
                        row["status"],
                    )
                )
                + "\n"
            )
        output.write("\nRole ID\tRole name\tSystem\tPrivilege IDs\n")
        for row in permissions["roles"]:
            privileges = "unknown" if row["privilege"] is None else ", ".join(row["privilege"])
            output.write(f"{row['roleId']}\t{row['name']}\t{str(row['system']).lower()}\t{privileges}\n")
        if permissions["conflicting_role_ids"]:
            conflicts = ", ".join(map(str, permissions["conflicting_role_ids"]))
            output.write(f"Conflicting role IDs\t{conflicts}\n")
        effective = permissions.get("effective_privileges")
        if effective is not None:
            output.write(f"\nSaved privilege checks for {effective['userName']}\n")
            output.write(f"Unreported checks\t{effective['unreported_checks']} of {effective['requested_checks']}\n")
            output.write("Entity type\tEntity ID\tPrivilege ID\tStatus\n")
            for row in effective["observations"]:
                output.write(
                    "\t".join((row["entity"]["type"], row["entity"]["value"], row["privId"], row["status"])) + "\n"
                )


def run_vmware_inventory(args: argparse.Namespace, _logger: Any) -> int:
    try:
        if getattr(args, "targets", None):
            if (
                args.asset is not None
                or args.permissions_file is not None
                or args.advisory_file is not None
                or args.input_format != "json"
            ):
                raise ValueError("offline import options require --inventory-file")
            if not math.isfinite(args.timeout) or args.timeout <= 0 or args.retries < 0:
                raise ValueError("--timeout must be finite and positive; --retries must be nonnegative")
            if args.workers <= 0:
                raise ValueError("--workers must be positive")
            if not math.isfinite(args.discover_time) or args.discover_time <= 0:
                raise ValueError("--discover-time must be finite and positive")
            if (args.username is None) != (args.password is None):
                raise ValueError("--username and --password must be supplied together")
            if args.api_token is not None and args.username is not None:
                raise ValueError("--api-token and username/password cannot be combined")
            from .vmware_live import run_live_vmware

            return run_live_vmware(args, _logger)
        if (
            args.username is not None
            or args.password is not None
            or args.api_token is not None
            or args.api_version is not None
            or args.discover
            or getattr(args, "defcreds", False)
            or args.enum_cve
            or args.proxy
            or args.tls_ca
            or args.insecure
            or args.product != "auto"
        ):
            raise ValueError("live API options require --targets")
        if args.input_format in VMWARE_EXPORT_FORMATS:
            if args.asset is None:
                raise ValueError(f"--input-format {args.input_format} requires --asset")
        elif args.asset is not None:
            raise ValueError("--asset applies only to saved VMware export formats")
        raw = _read_local_file(Path(args.inventory_file))
        unreported_hosts = None
        if args.input_format == _VSPHERE_HOSTS_FORMAT:
            inventory_rows, unreported_hosts = _parse_vsphere_hosts(raw, _field(args.asset, "asset", required=True))
        else:
            inventory_rows = _parse_inventory(raw, args.input_format, args.asset)
        report = _report(inventory_rows)
        if unreported_hosts is not None:
            report["assets"] += len(unreported_hosts)
            report["unreported_hosts"] = unreported_hosts
        if args.advisory_file is not None:
            _add_advisory_review(
                report, _parse_advisories(_read_local_file(Path(args.advisory_file), label="advisory file"))
            )
        if args.permissions_file is not None:
            report["permission_review"] = _permissions_review(
                _read_local_file(Path(args.permissions_file), label="permissions file"), inventory_rows
            )
        if args.output:
            path = Path(args.output)
            # Publish only the finished report and let the filesystem reject
            # an existing destination, including symlinks and the source file.
            with tempfile.TemporaryDirectory(dir=path.parent, prefix=".redposture-vmware-") as directory:
                prepared = Path(directory) / "report"
                prepared.touch(mode=0o600, exist_ok=False)
                with prepared.open("w", encoding="utf-8", newline="\n") as output:
                    _write_report(report, args.output_format, output)
                os.link(prepared, path)
        else:
            _write_report(report, args.output_format, sys.stdout)
    except FileExistsError:
        print("[error] VMware inventory: output file already exists", file=sys.stderr)
        return 2
    except UnicodeDecodeError:
        print("[error] VMware inventory: input must use UTF-8", file=sys.stderr)
        return 2
    except (OSError, ValueError, csv.Error, RecursionError) as exc:
        # Do not echo untrusted file contents or terminal controls in diagnostics.
        detail = str(exc) if isinstance(exc, (ValueError, csv.Error)) else type(exc).__name__
        print(f"[error] VMware inventory: {detail}", file=sys.stderr)
        return 2
    return 0
