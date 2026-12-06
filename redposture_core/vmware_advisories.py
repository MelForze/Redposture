"""Conservative offline assessments from selected Broadcom VMware VMSAs.

Only response-matrix conditions represented here are assessed. A ``possible``
result is a patch candidate based on the vendor's affected branch and fixed
boundary; it is not a finding that an exploit is present or that a host is
vulnerable. Missing or ambiguous evidence is reported as ``unknown``.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

_NUMBERS = re.compile(r"(\d+(?:\.\d+){1,7})(?:[-+]([A-Za-z0-9.-]+))?\Z")
_VMSA_2025_0004 = (
    "https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/25390"
)
_VMSA_2025_0012 = (
    "https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/security-advisories/0/25738"
)
_VMSA_2026_0009 = (
    "https://support.broadcom.com/web/ecx/support-content-notification/"
    "-/external/content/SecurityAdvisories/"
    "VMSA-2026-0009--VMware-vCenter--Tools--and-SDDC-Manager-updates-address-multiple-vulnerabilities--"
    "CVE-2026-123890--CVE-2026-123891--CVE-2026-123892--CVE-2026-123893--CVE-2026-123894-/39495"
)


def _version(value: Any) -> tuple[int, ...] | None:
    if not isinstance(value, str):
        return None
    value = value.strip()
    match = _NUMBERS.fullmatch(value)
    if match is None:
        return None
    if match.group(2) is not None and not match.group(2).isdecimal():
        # Numeric vendor build suffixes are represented in VMware releases.
        # An unqualified rc/custom suffix cannot prove a final fixed version.
        return None
    return tuple(int(part) for part in match.group(1).split("."))


def _compare(left: tuple[int, ...], right: tuple[int, ...]) -> int:
    width = max(len(left), len(right))
    a, b = left + (0,) * (width - len(left)), right + (0,) * (width - len(right))
    return (a > b) - (a < b)


def _assessment(
    row: Mapping[str, Any],
    *,
    vmsa: str,
    cves: tuple[str, ...],
    condition: str,
    reference: str,
    status: str,
    reason: str,
    fixed: str | None = None,
) -> dict[str, Any]:
    return {
        "asset": row.get("asset"),
        "product": row.get("product"),
        "version": row.get("version"),
        "build": row.get("build"),
        "vmsa": vmsa,
        "cves": list(cves),
        "status": status,
        "reason": reason,
        "advisory_condition": condition,
        "fixed_version": fixed,
        "reference": reference,
    }


def _version_assessment(
    row: Mapping[str, Any],
    *,
    vmsa: str,
    cves: tuple[str, ...],
    condition: str,
    fixed: str,
    reference: str,
    branch: tuple[int, ...],
) -> dict[str, Any]:
    observed = _version(row.get("version"))
    fixed_tuple = _version(fixed)
    base: dict[str, Any] = {
        "vmsa": vmsa,
        "cves": cves,
        "condition": condition,
        "fixed": fixed,
        "reference": reference,
    }
    if observed is None or fixed_tuple is None:
        return _assessment(row, **base, status="unknown", reason="version_missing_or_unparseable")
    if observed[: len(branch)] != branch:
        return _assessment(row, **base, status="unknown", reason="version_branch_not_explicitly_covered")
    relation = _compare(observed, fixed_tuple)
    if relation < 0:
        return _assessment(row, **base, status="possible", reason="version_precedes_vendor_fixed_version")
    if relation > 0:
        return _assessment(row, **base, status="not_candidate", reason="version_is_after_vendor_fixed_version")
    return _assessment(row, **base, status="not_candidate", reason="version_matches_vendor_fixed_version")


def assess_vmware_advisories(inventory: list[dict]) -> dict:
    """Assess inventory against a small, source-backed Broadcom VMSA set.

    Inputs use the normalized product IDs from ``vmware_inventory``. The result
    contains assessments only for represented products and advisory rows. It
    deliberately returns unknown where the VMSA requires platform/build data
    that the supplied row does not establish.
    """
    if not isinstance(inventory, list):
        raise TypeError("inventory must be a list of records")
    results: list[dict[str, Any]] = []

    for raw in inventory:
        if not isinstance(raw, dict):
            continue
        product = raw.get("product")
        if product == "vmware.vcenter_server":
            ref = _VMSA_2026_0009
            observed = _version(raw.get("version"))
            branches = {(9, 1): "9.1.1.0200", (9, 0): "9.0.2.0200"}
            vcenter_branch: tuple[int, int] | None = None
            if observed is not None and len(observed) >= 2:
                vcenter_branch = (observed[0], observed[1])
            if vcenter_branch is None or vcenter_branch not in branches:
                results.append(
                    _assessment(
                        raw,
                        vmsa="VMSA-2026-0009.1",
                        cves=("CVE-2026-123890",),
                        condition="vCenter 9.1.x.x or 9.0.x.x; 8.0 and older require build-specific review",
                        fixed=None,
                        reference=ref,
                        status="unknown",
                        reason=(
                            "version_missing_or_unparseable"
                            if observed is None
                            else "version_branch_not_explicitly_covered"
                        ),
                    )
                )
            else:
                vcenter_fixed = branches[vcenter_branch]
                results.append(
                    _version_assessment(
                        raw,
                        vmsa="VMSA-2026-0009.1",
                        cves=("CVE-2026-123890",),
                        condition=(
                            f"vCenter {vcenter_branch[0]}.{vcenter_branch[1]}.x.x; "
                            f"fixed at {vcenter_fixed} or later in that branch"
                        ),
                        fixed=vcenter_fixed,
                        reference=ref,
                        branch=vcenter_branch,
                    )
                )

        elif product == "vmware.esxi":
            ref = _VMSA_2025_0004
            esxi_cves = ("CVE-2025-22224", "CVE-2025-22225", "CVE-2025-22226")
            # Broadcom publishes branch-specific fixed builds. The inventory
            # must include a build to compare; branch names alone are not enough.
            fixed_by_branch: dict[tuple[int, ...], tuple[int, str]] = {
                (8, 0, 3): (24585383, "ESXi 8.0 U3d build 24585383"),
                (8, 0, 2): (24585300, "ESXi 8.0 U2d build 24585300"),
                (7, 0, 3): (24585291, "ESXi 7.0 U3s build 24585291"),
            }
            observed = _version(raw.get("version"))
            esxi_selected = None if observed is None else fixed_by_branch.get(observed[:3])
            esxi_base: dict[str, Any] = dict(
                vmsa="VMSA-2025-0004",
                cves=esxi_cves,
                condition=(
                    "ESXi 8.0 U3, 8.0 U2, or 7.0 U3; compare within the matching branch to Broadcom's fixed build"
                ),
                fixed=None,
                reference=ref,
            )
            if esxi_selected is None:
                results.append(
                    _assessment(
                        raw,
                        **esxi_base,
                        status="unknown",
                        reason="version_branch_not_explicitly_covered",
                    )
                )
            else:
                esxi_fixed_build, esxi_fixed_text = esxi_selected
                build = raw.get("build")
                if not isinstance(build, str) or not build.isdigit():
                    results.append(
                        _assessment(
                            raw,
                            **{**esxi_base, "fixed": esxi_fixed_text},
                            status="unknown",
                            reason="branch_fixed_build_comparison_requires_numeric_build",
                        )
                    )
                elif int(build) < esxi_fixed_build:
                    results.append(
                        _assessment(
                            raw,
                            **{**esxi_base, "fixed": esxi_fixed_text},
                            status="possible",
                            reason="build_precedes_vendor_fixed_build_in_same_branch",
                        )
                    )
                elif int(build) == esxi_fixed_build:
                    results.append(
                        _assessment(
                            raw,
                            **{**esxi_base, "fixed": esxi_fixed_text},
                            status="not_candidate",
                            reason="build_matches_vendor_fixed_build",
                        )
                    )
                else:
                    results.append(
                        _assessment(
                            raw,
                            **{**esxi_base, "fixed": esxi_fixed_text},
                            status="not_candidate",
                            reason="build_is_after_vendor_fixed_build_in_same_branch",
                        )
                    )

        elif product == "vmware.nsx":
            ref = _VMSA_2025_0012
            nsx_cves = ("CVE-2025-22243", "CVE-2025-22244", "CVE-2025-22245")
            observed = _version(raw.get("version"))
            if observed is None:
                results.append(
                    _assessment(
                        raw,
                        vmsa="VMSA-2025-0012.1",
                        cves=nsx_cves,
                        condition="NSX 4.2.x, 4.1.x, 4.0.x, or NSX-T 3.2.x; see response matrix",
                        fixed=None,
                        reference=ref,
                        status="unknown",
                        reason="version_missing_or_unparseable",
                    )
                )
            else:
                # Respect the distinct 4.2.1 backport line. Broadcom's 4.0.x
                # row specifies an upgrade to 4.1.2.6 as its fixed release.
                nsx_line = observed[:3]
                nsx_lines: dict[tuple[int, ...], tuple[str, tuple[int, ...]]] = {
                    (4, 2, 1): ("4.2.1.4", (4, 2, 1, 4)),
                    (4, 2): ("4.2.2.1", (4, 2, 2, 1)),
                    (4, 1): ("4.1.2.6", (4, 1, 2, 6)),
                    (4, 0): ("4.1.2.6", (4, 1, 2, 6)),
                    (3, 2): ("3.2.4.2", (3, 2, 4, 2)),
                }
                nsx_selected = nsx_lines.get(nsx_line if nsx_line == (4, 2, 1) else observed[:2])
                if nsx_selected is None:
                    results.append(
                        _assessment(
                            raw,
                            vmsa="VMSA-2025-0012.1",
                            cves=nsx_cves,
                            condition="NSX 4.2.x, 4.1.x, 4.0.x, or NSX-T 3.2.x only",
                            fixed=None,
                            reference=ref,
                            status="unknown",
                            reason="version_branch_not_explicitly_covered",
                        )
                    )
                else:
                    nsx_fixed, nsx_fixed_tuple = nsx_selected
                    relation = _compare(observed[:4], nsx_fixed_tuple)
                    if relation < 0:
                        nsx_status, nsx_reason = "possible", "version_precedes_vendor_fixed_version"
                    elif relation > 0:
                        nsx_status, nsx_reason = "not_candidate", "version_is_after_vendor_fixed_version"
                    else:
                        nsx_status, nsx_reason = "not_candidate", "version_matches_vendor_fixed_version"
                    results.append(
                        _assessment(
                            raw,
                            vmsa="VMSA-2025-0012.1",
                            cves=nsx_cves,
                            condition=f"NSX version branch fixed at {nsx_fixed} or later in that branch",
                            fixed=nsx_fixed,
                            reference=ref,
                            status=nsx_status,
                            reason=nsx_reason,
                        )
                    )

        elif product == "vmware.sddc_manager":
            ref = _VMSA_2026_0009
            sddc_rows: tuple[tuple[tuple[int, ...], str, tuple[str, ...]], ...] = (
                ((9, 1), "9.1.0.0", ("CVE-2026-123891", "CVE-2026-123892")),
                ((9, 1), "9.1.1.0", ("CVE-2026-123893",)),
                ((9, 0), "9.0.2.0100", ("CVE-2026-123891", "CVE-2026-123892", "CVE-2026-123893")),
                ((5,), "5.2.5", ("CVE-2026-123891", "CVE-2026-123892", "CVE-2026-123893")),
            )
            sddc_version = _version(raw.get("version"))
            sddc_matched = False
            if sddc_version is None:
                results.append(
                    _assessment(
                        raw,
                        vmsa="VMSA-2026-0009.1",
                        cves=("CVE-2026-123891", "CVE-2026-123892", "CVE-2026-123893"),
                        condition="SDDC Manager 9.1.x.x, 9.0.x.x, or 5.x; fixed versions are branch/CVE-specific",
                        fixed=None,
                        reference=ref,
                        status="unknown",
                        reason="version_missing_or_unparseable",
                    )
                )
            else:
                for sddc_branch, sddc_fixed, sddc_cves in sddc_rows:
                    if sddc_version[: len(sddc_branch)] == sddc_branch:
                        sddc_matched = True
                        results.append(
                            _version_assessment(
                                raw,
                                vmsa="VMSA-2026-0009.1",
                                cves=sddc_cves,
                                condition=(
                                    f"SDDC Manager {'.'.join(map(str, sddc_branch))}.x; "
                                    f"fixed at {sddc_fixed} or later in that branch"
                                ),
                                fixed=sddc_fixed,
                                reference=ref,
                                branch=sddc_branch,
                            )
                        )
                if not sddc_matched:
                    results.append(
                        _assessment(
                            raw,
                            vmsa="VMSA-2026-0009.1",
                            cves=("CVE-2026-123891", "CVE-2026-123892", "CVE-2026-123893"),
                            condition="SDDC Manager 9.1.x.x, 9.0.x.x, or 5.x only",
                            fixed=None,
                            reference=ref,
                            status="unknown",
                            reason="version_branch_not_explicitly_covered",
                        )
                    )

        elif product == "vmware.tools":
            ref = _VMSA_2026_0009
            version = _version(raw.get("version"))
            platform = raw.get("platform", raw.get("os"))
            condition = (
                "VMware Tools 13.x.x.x or 12.3.x/12.4.x/12.5.x on Windows; fixed at 13.1.5.0 or 12.5.5 respectively"
            )
            if not isinstance(platform, str) or platform.strip().lower() not in {"windows", "win"}:
                results.append(
                    _assessment(
                        raw,
                        vmsa="VMSA-2026-0009.1",
                        cves=("CVE-2026-123894",),
                        condition=condition,
                        fixed=None,
                        reference=ref,
                        status="unknown",
                        reason="windows_guest_platform_not_established",
                    )
                )
            elif version is None:
                results.append(
                    _assessment(
                        raw,
                        vmsa="VMSA-2026-0009.1",
                        cves=("CVE-2026-123894",),
                        condition=condition,
                        fixed=None,
                        reference=ref,
                        status="unknown",
                        reason="version_missing_or_unparseable",
                    )
                )
            else:
                tools_fixed: str | None = None
                tools_branch: tuple[int, ...] | None = None
                if version[0] == 13:
                    tools_fixed, tools_branch = "13.1.5.0", (13,)
                elif version[0] == 12 and version[1] in {3, 4, 5}:
                    tools_fixed, tools_branch = "12.5.5", (12,)
                if tools_fixed is None or tools_branch is None:
                    results.append(
                        _assessment(
                            raw,
                            vmsa="VMSA-2026-0009.1",
                            cves=("CVE-2026-123894",),
                            condition=condition,
                            fixed=None,
                            reference=ref,
                            status="unknown",
                            reason="version_branch_not_explicitly_covered",
                        )
                    )
                else:
                    results.append(
                        _version_assessment(
                            raw,
                            vmsa="VMSA-2026-0009.1",
                            cves=("CVE-2026-123894",),
                            condition=condition,
                            fixed=tools_fixed,
                            reference=ref,
                            branch=tools_branch,
                        )
                    )

    return {
        "source": "Broadcom VMware Security Advisories",
        "scope": "selected_offline_vmsa_response_matrix_conditions",
        "assessments": results,
        "limitations": [
            "possible is a patch-review candidate, not a confirmed vulnerability",
            "absence from this selected advisory set does not mean unaffected",
            "product versions and builds are administrator-provided and are not independently verified",
        ],
    }
