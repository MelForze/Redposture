"""Exercise the offline VMware command through its public CLI."""

from __future__ import annotations

import json
import os
import stat

import pytest

from redposture_core.cli import main


def test_catalogue_import_preserves_known_product_ids(tmp_path, capsys):
    suffixes = (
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
    products = {f"vmware.{suffix}" for suffix in suffixes}
    assert len(products) == len(suffixes) == 48
    source = tmp_path / "inventory.json"
    source.write_text(json.dumps([{"asset": "site-a", "product": p, "version": "8.0.3"} for p in sorted(products)]))
    assert main(["vmware", "--inventory-file", str(source), "-f", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["assets"] == 1
    assert report["status_counts"] == {"reported": len(products)}
    assert {row["product"] for row in report["records"]} == products


def test_import_reports_duplicate_conflict_missing_and_unknown_without_inference(tmp_path, capsys):
    source = tmp_path / "inventory.json"
    rows = [
        {"asset": "rack-2", "product": "vmware.cloud_foundation", "version": "9.1"},
        {"asset": "rack-2", "product": "vmware.esxi"},
        {"asset": "rack-2", "product": "vmware.nsx", "version": "4.2.0", "build": "001"},
        {"asset": "rack-2", "product": "vmware.nsx", "version": "4.2.0", "build": "002"},
        {"asset": "rack-2", "product": "vmware.qa_future_component"},
    ]
    source.write_text(json.dumps([*rows, rows[2]]))
    args = ["vmware", "--inventory-file", str(source), "--no-color"]
    assert main([*args, "-f", "json"]) == 0
    raw = capsys.readouterr().out
    report = json.loads(raw)
    assert "\x1b" not in raw
    assert report["duplicates_removed"] == 1
    assert report["status_counts"] == {"reported": 1, "version_unknown": 1, "conflicting": 2, "unrecognized_product": 1}
    assert [r["build"] for r in report["records"] if r["product"] == "vmware.nsx"] == ["001", "002"]
    esxi = next(r for r in report["records"] if r["product"] == "vmware.esxi")
    assert esxi["version"] is None and esxi["build"] is None
    assert main(args) == 0
    rendered = capsys.readouterr().out
    assert "\x1b" not in rendered and "conflicting" in rendered and "vmware.qa_future_component" in rendered


@pytest.mark.parametrize(
    "product_line,api_type,product",
    [
        ("vpx", "VirtualCenter", "vcenter_server"),
        ("embeddedEsx", "HostAgent", "esxi"),
        ("esx", "HostAgent", "esx"),
        ("esxio", "HostAgent", "esxio"),
        ("gsx", "HostAgent", "server"),
    ],
)
def test_saved_about_info_uses_product_version_and_build_only(tmp_path, capsys, product_line, api_type, product):
    source = tmp_path / "about.json"
    source.write_text(
        json.dumps(
            {
                "vendor": "VMware, Inc.",
                "productLineId": product_line,
                "apiType": api_type,
                "apiVersion": "9.1.0",
                "version": "8.0.3",
                "build": "12345",
                "instanceUuid": "must-not-appear-in-report",
            }
        )
    )
    assert (
        main(
            [
                "vmware",
                "--inventory-file",
                str(source),
                "--input-format",
                "vsphere-about",
                "--asset",
                "lab",
                "-f",
                "json",
            ]
        )
        == 0
    )
    raw = capsys.readouterr().out
    assert "must-not-appear-in-report" not in raw
    assert json.loads(raw)["records"] == [
        {
            "asset": "lab",
            "product": f"vmware.{product}",
            "version": "8.0.3",
            "build": "12345",
            "status": "reported",
            "conflicting": False,
        }
    ]


@pytest.mark.parametrize(
    "vendor,line,api",
    [("Other", "vpx", "VirtualCenter"), ("VMware", "gsx", "VirtualCenter"), ("VMware", "hostd", "HostAgent")],
)
def test_saved_about_info_rejects_ambiguous_identity(tmp_path, capsys, vendor, line, api):
    source = tmp_path / "about.json"
    source.write_text(json.dumps({"vendor": vendor, "productLineId": line, "apiType": api}))
    assert main(["vmware", "--inventory-file", str(source), "--input-format", "vsphere-about", "--asset", "lab"]) == 2
    captured = capsys.readouterr()
    assert not captured.out and "unsupported or inconsistent" in captured.err


def test_saved_vsphere_hosts_keeps_builds_and_unreported_hosts_separate(tmp_path, capsys):
    def host(identifier, product):
        return {
            "obj": {"type": "HostSystem", "value": identifier},
            "propSet": [{"name": "summary.config.product", "val": product}],
        }

    esxi = {"vendor": "VMware", "productLineId": "embeddedEsx", "apiType": "HostAgent", "version": "8.0.3"}
    source, advisories = tmp_path / "hosts.json", tmp_path / "advisories.json"
    source.write_text(
        json.dumps(
            {
                "objects": [
                    host("host-22", {**esxi, "build": "00123", "apiVersion": "9.0"}),
                    {
                        "obj": {"type": "HostSystem", "value": "host-11"},
                        "missingSet": [{"path": "summary.config.product", "fault": {"detail": "internal-fault"}}],
                    },
                    host("host-33", {**esxi, "build": "00999"}),
                    host("host-44", {**esxi, "productLineId": "vpx", "apiType": "VirtualCenter"}),
                    {"obj": {"type": "VirtualMachine", "value": "vm-11"}},
                ]
            }
        )
    )
    advisories.write_text(
        """[{"product":"vmware.esxi","version":"8.0.3","build":"00123","cve":"CVE-2099-0100","vmsa":"VMSA-2099-0001"}]"""
    )
    args = [
        "vmware",
        "--inventory-file",
        str(source),
        "--input-format",
        "vsphere-hosts",
        "--asset",
        "lab",
        "--advisory-file",
        str(advisories),
        "--no-color",
    ]
    assert main([*args, "-f", "json"]) == 0
    raw = capsys.readouterr().out
    report = json.loads(raw)
    assert report["assets"] == 4
    records = report["records"]
    assert [
        (row["asset"], row["product"], row["version"], row["build"], row["advisory_status"]) for row in records
    ] == [
        ("lab/host-22", "vmware.esxi", "8.0.3", "00123", "exact_match"),
        ("lab/host-33", "vmware.esxi", "8.0.3", "00999", "no_exact_match"),
    ]
    assert report["unreported_hosts"] == [
        {"asset": "lab/host-11", "status": "unreported_product"},
        {"asset": "lab/host-44", "status": "unusable_product"},
    ]
    assert main(args) == 0
    txt = capsys.readouterr().out
    assert "lab/host-11\tunreported_product" in txt and "lab/host-44\tunusable_product" in txt
    for output in (raw, txt):
        assert not any(value in output for value in ("\x1b", "internal-fault", "vm-11"))


@pytest.mark.parametrize(
    "document,reason",
    [
        ({"objects": [], "token": "private-opaque-token"}, "has a continuation token"),
        ({"objects": [42]}, "managed object reference"),
        (
            {"objects": [{"obj": {"type": "HostSystem", "value": "host-1"}}] * 2},
            "duplicate HostSystem reference",
        ),
        (
            {
                "objects": [
                    {
                        "obj": {"type": "HostSystem", "value": "host-1"},
                        "propSet": [{"name": "summary.config.product", "val": None}] * 2,
                    }
                ]
            },
            "duplicate summary.config.product",
        ),
    ],
)
def test_saved_vsphere_hosts_rejects_incomplete_or_ambiguous_export(tmp_path, capsys, document, reason):
    source = tmp_path / "hosts.json"
    source.write_text(json.dumps(document))
    assert main(["vmware", "--inventory-file", str(source), "--input-format", "vsphere-hosts", "--asset", "lab"]) == 2
    captured = capsys.readouterr()
    assert not captured.out and reason in captured.err and "private-opaque-token" not in captured.err


@pytest.mark.parametrize(
    "input_format,export,product,version",
    [
        (
            "nsx-node-version",
            {"node_version": "4.2.1.3.0.24533885", "product_version": "4.2.1.3.0.24533884"},
            "vmware.nsx",
            "4.2.1.3.0.24533884",
        ),
        (
            "sddc-manager",
            {"fqdn": "sddc.internal.invalid", "version": "5.2.1.0-00123"},
            "vmware.sddc_manager",
            "5.2.1.0-00123",
        ),
        (
            "vcf-system-release",
            {
                "product": "VCF",
                "version": "5.2.1.0",
                "minCompatibleVcfVersion": "5.2.0.0",
                "bom": [{"name": "VCENTER", "version": "8.0.3", "publicName": "must-not-be-copied"}],
            },
            "vmware.cloud_foundation",
            "5.2.1.0",
        ),
    ],
)
def test_saved_product_export_preserves_vendor_version_without_inferred_build(
    tmp_path, capsys, input_format, export, product, version
):
    source, advisories = tmp_path / "export.json", tmp_path / "advisories.json"
    source.write_text(json.dumps({**export, "apiVersion": "9.9", "build": "99999", "metadata": "must-not-be-copied"}))
    advisories.write_text(
        json.dumps(
            [
                {
                    "product": product,
                    "version": version,
                    "build": "99999",
                    "cve": "CVE-2099-0100",
                    "vmsa": "VMSA-2099-0001",
                }
            ]
        )
    )
    args = ["vmware", "--inventory-file", str(source), "--input-format", input_format, "--asset", "lab", "--no-color"]
    assert main([*args, "--advisory-file", str(advisories), "-f", "json"]) == 0
    raw = capsys.readouterr().out
    report = json.loads(raw)
    assert report["records"] == [
        {
            "asset": "lab",
            "product": product,
            "version": version,
            "build": None,
            "status": "reported",
            "conflicting": False,
            "advisory_status": "unknown",
        }
    ]
    assert report["advisory_review"]["matched_builds"] == []
    assert main(args) == 0
    txt = capsys.readouterr().out
    assert product in txt and version in txt
    for output in (raw, txt):
        assert all(value not in output for value in ("\x1b", "must-not-be-copied", "sddc.internal.invalid", "24533885"))


@pytest.mark.parametrize(
    "input_format,export,reason",
    [
        ("nsx-node-version", [], "JSON object"),
        ("nsx-node-version", {"product_version": "4.2.1"}, "node_version"),
        ("nsx-node-version", {"node_version": "4.2.1", "product_version": 42}, "product_version"),
        ("sddc-manager", {"version": "5.2.1"}, "include an id"),
        ("sddc-manager", {"id": "manager", "apiVersion": "5.2.1"}, "version"),
        ("sddc-manager", {"id": True, "version": "5.2.1"}, "id must be printable text"),
    ],
)
def test_invalid_saved_product_export_produces_no_report(tmp_path, capsys, input_format, export, reason):
    source = tmp_path / "export.json"
    source.write_text(json.dumps(export))
    assert main(["vmware", "--inventory-file", str(source), "--input-format", input_format, "--asset", "lab"]) == 2
    captured = capsys.readouterr()
    assert not captured.out and reason in captured.err


@pytest.mark.parametrize(
    "optional_fields,version,build",
    [({}, "9.1.2", None), ({"patch": 0}, "9.1.2.0", None), ({"patch": 1, "buildNumber": 12345}, "9.1.2.1", "12345")],
)
def test_saved_vcf_operations_uses_reported_numeric_version_and_build(
    tmp_path, capsys, optional_fields, version, build
):
    source = tmp_path / "operations.json"
    source.write_text(
        json.dumps({"releaseName": "VCF Operations 9.0.0", "major": 9, "minor": 1, "minorMinor": 2, **optional_fields})
    )
    args = [
        "vmware",
        "--inventory-file",
        str(source),
        "--input-format",
        "vcf-ops-version",
        "--asset",
        "lab",
        "--no-color",
    ]
    assert main([*args, "-f", "json"]) == 0
    raw = capsys.readouterr().out
    assert "\x1b" not in raw
    assert json.loads(raw)["records"] == [
        {
            "asset": "lab",
            "product": "vmware.vcf_operations",
            "version": version,
            "build": build,
            "status": "reported",
            "conflicting": False,
        }
    ]
    assert main(args) == 0
    txt = capsys.readouterr().out
    assert "\x1b" not in txt and f"vmware.vcf_operations\t{version}\t{build or '—'}" in txt


@pytest.mark.parametrize(
    "optional_fields,invalid_field",
    [
        ({"minorMinor": None}, "minorMinor"),
        ({"major": True}, "major"),
        ({"patch": -1}, "patch"),
        ({"buildNumber": "12345"}, "buildNumber"),
        ({"buildNumber": 2**31}, "buildNumber"),
    ],
)
def test_saved_vcf_operations_rejects_invalid_numeric_fields(tmp_path, capsys, optional_fields, invalid_field):
    source = tmp_path / "operations.json"
    source.write_text(
        json.dumps({"releaseName": "VCF Operations 9.1.2", "major": 9, "minor": 1, "minorMinor": 2, **optional_fields})
    )
    assert main(["vmware", "--inventory-file", str(source), "--input-format", "vcf-ops-version", "--asset", "lab"]) == 2
    captured = capsys.readouterr()
    assert not captured.out and f"{invalid_field} must be a nonnegative 32-bit integer" in captured.err


def test_saved_vcf_release_rejects_wrong_product_identity(tmp_path, capsys):
    source = tmp_path / "release.json"
    source.write_text(
        json.dumps({"product": "SDDC Manager", "version": "5.2.1.0", "minCompatibleVcfVersion": "5.2.0.0", "bom": []})
    )
    assert (
        main(["vmware", "--inventory-file", str(source), "--input-format", "vcf-system-release", "--asset", "lab"]) == 2
    )
    captured = capsys.readouterr()
    assert not captured.out and "expected a VCF Release object" in captured.err


@pytest.mark.parametrize("output_format", ["txt", "json"])
def test_csv_creates_plain_private_report_and_never_overwrites(tmp_path, capsys, output_format):
    source = tmp_path / "inventory.csv"
    source.write_text('asset,product,version,build\n"site, a",vmware.vsan,8.0.3,001\n', encoding="utf-8-sig")
    report = tmp_path / f"report.{output_format}"
    args = ["vmware", "--inventory-file", str(source), "--input-format", "csv", "-f", output_format, "-o", str(report)]
    assert main(args) == 0
    saved = report.read_text(encoding="utf-8")
    assert "site, a" in saved and "001" in saved and "\x1b" not in saved
    if os.name == "posix":
        assert stat.S_IMODE(report.stat().st_mode) & 0o077 == 0
    assert main(args) == 2
    assert report.read_text(encoding="utf-8") == saved
    assert "output file already exists" in capsys.readouterr().err
    assert not list(tmp_path.glob(".redposture-vmware-*"))


@pytest.mark.parametrize(
    "data,input_format,reason",
    [
        (b"\xff", "json", "UTF-8"),
        (b'{"product":"vmware.vsan"}', "json", "JSON array"),
        (b'[{"asset":"lab","asset":"second","product":"vmware.vsan"}]', "json", "unique field"),
        (b'[{"asset":"lab","product":"vmware.vsan","build":42}]', "json", "printable text"),
        (b'[{"asset":"lab\\u001b[2J","product":"vmware.vsan"}]', "json", "printable text"),
        (b'[{"asset":"lab","product":"vmware.vsan","token":"private-field"}]', "json", "expected asset"),
        (b"asset,product,product\nlab,vmware.vsan,vmware.nsx\n", "csv", "CSV header"),
        (b"asset,product\nlab,vmware.vsan,extra\n", "csv", "CSV row 2"),
    ],
)
def test_malformed_inputs_do_not_emit_partial_reports(tmp_path, capsys, data, input_format, reason):
    source, output = tmp_path / "inventory", tmp_path / "report"
    source.write_bytes(data)
    assert main(["vmware", "--inventory-file", str(source), "--input-format", input_format, "-o", str(output)]) == 2
    captured = capsys.readouterr()
    assert not captured.out and reason in captured.err and "\x1b" not in captured.err
    assert "private-field" not in captured.err and not output.exists()


@pytest.mark.parametrize(
    "input_format",
    ["vsphere-about", "vsphere-hosts", "nsx-node-version", "sddc-manager", "vcf-system-release", "vcf-ops-version"],
)
def test_requires_asset_only_for_saved_vendor_exports(tmp_path, capsys, input_format):
    source = tmp_path / "inventory.json"
    source.write_text("[]")
    base = ["vmware", "--inventory-file", str(source)]
    assert main([*base, "--asset", "lab"]) == 2
    assert "--asset applies only" in capsys.readouterr().err
    assert main([*base, "--input-format", input_format]) == 2
    assert "requires --asset" in capsys.readouterr().err


def test_rejects_oversize_and_nonregular_inputs(tmp_path, capsys):
    large = tmp_path / "large"
    with large.open("wb") as handle:
        handle.truncate(16 * 1024 * 1024 + 1)
    assert main(["vmware", "--inventory-file", str(large)]) == 2
    assert "exceeds 16 MiB" in capsys.readouterr().err
    assert main(["vmware", "--inventory-file", str(tmp_path)]) == 2
    assert "regular file" in capsys.readouterr().err


@pytest.mark.parametrize("flag", ["--targets"])
def test_vmware_command_rejects_incompatible_input_modes(flag):
    with pytest.raises(SystemExit) as result:
        main(["vmware", "--inventory-file", "missing", flag])
    assert result.value.code == 2


@pytest.mark.parametrize("flag", ["--defcreds", "--enum-cve", "--insecure"])
def test_offline_inventory_rejects_live_only_options(tmp_path, capsys, flag):
    source = tmp_path / "inventory.json"
    source.write_text("[]")
    assert main(["vmware", "--inventory-file", str(source), flag]) == 2
    captured = capsys.readouterr()
    assert not captured.out and "live API options require --targets" in captured.err


@pytest.mark.parametrize(
    "options,reason",
    [
        (["--timeout", "nan"], "--timeout"),
        (["--timeout", "0"], "--timeout"),
        (["--retries", "-1"], "--retries"),
        (["-u", "reader"], "supplied together"),
        (["--asset", "offline-id"], "offline import options"),
    ],
)
def test_live_vmware_validates_arguments_before_opening_network(capsys, options, reason):
    assert main(["vmware", "-t", "https://127.0.0.1:443", *options]) == 2
    captured = capsys.readouterr()
    assert not captured.out and reason in captured.err


def test_advisory_matches_are_exact_deduplicated_and_public_cli_consistent(tmp_path, capsys):
    source, advisories = tmp_path / "inventory.json", tmp_path / "advisories.json"
    common = {"product": "vmware.vcenter_server", "version": "8.0.3", "build": "00123"}
    references = {"cve": "CVE-2099-0100", "vmsa": "VMSA-2099-0001.1"}
    exact = {**common, **references}
    advisories.write_text(json.dumps([exact, exact, {**exact, "cve": "CVE-2099-0101"}]))
    source.write_text(
        json.dumps(
            [
                {**common, "asset": "exact-a"},
                {**common, "asset": "exact-b"},
                {**common, "asset": "other-build", "build": "123"},
                {**common, "asset": "other-version", "version": "8.0.03"},
                {**common, "asset": "other-product", "product": "vmware.esxi"},
                {**common, "asset": "missing-build", "build": None},
                {**common, "asset": "missing-version", "version": None},
                {**common, "asset": "conflict"},
                {**common, "asset": "conflict", "build": "00124"},
                {**common, "asset": "unknown-product", "product": "vmware.unknown"},
            ]
        )
    )
    cli = ["vmware", "--inventory-file", str(source), "--advisory-file", str(advisories), "--no-color"]
    assert main([*cli, "-f", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    for row in report["records"]:
        if row["asset"].startswith("exact-"):
            assert row["advisory_status"] == "exact_match"
        elif row["asset"].startswith("other-"):
            assert row["advisory_status"] == "no_exact_match"
        else:
            assert row["advisory_status"] == "unknown"
    assert report["advisory_review"] == {
        "source": "local_advisory_file",
        "matched_builds": [{**common, "references": [references, {**references, "cve": "CVE-2099-0101"}]}],
    }
    assert main(cli) == 0
    plain = capsys.readouterr().out
    assert plain.count("CVE-2099-0100") == 1
    assert "no_exact_match" in plain and "unknown" in plain and "\x1b" not in plain


@pytest.mark.parametrize(
    "changes,reason",
    [
        ({"product": "vmware.unknown"}, "unknown VMware product"),
        ({"build": ""}, "build is required"),
        ({"version": None}, "version must be printable"),
        ({"cve": "CVE-2099-0100\n"}, "cve must be printable"),
        ({"vmsa": "VMSA-2099-1"}, "canonical CVE and VMSA"),
        ({"extra": "private-value"}, "expected product, version, build, cve and vmsa"),
    ],
)
def test_invalid_advisory_file_does_not_publish_output(tmp_path, capsys, changes, reason):
    source, advisories, output = (tmp_path / name for name in ("inventory", "advisories", "report"))
    source.write_text("[]")
    entry = {
        "product": "vmware.vcenter_server",
        "version": "8.0.3",
        "build": "00123",
        "cve": "CVE-2099-0100",
        "vmsa": "VMSA-2099-0001",
        **changes,
    }
    advisories.write_text(json.dumps([entry]))
    assert main(["vmware", "--inventory-file", str(source), "--advisory-file", str(advisories), "-o", str(output)]) == 2
    captured = capsys.readouterr()
    assert "advisory row 1" in captured.err and reason in captured.err
    assert not captured.out and "private-value" not in captured.err and not output.exists()


def test_without_advisories_the_inventory_only_report_shape_stays_stable(tmp_path, capsys):
    source = tmp_path / "inventory.json"
    source.write_text('[{"asset":"node","product":"vmware.esxi","version":"8.0.3","build":"123"}]')
    assert main(["vmware", "--inventory-file", str(source), "-f", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert "advisory_review" not in report and "advisory_status" not in report["records"][0]
