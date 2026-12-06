"""Common options for individual inventory API endpoints."""

from __future__ import annotations

import argparse

PRODUCT_LABELS = {
    "zabbix": "Zabbix",
    "veeam": "Veeam Backup & Replication",
    "ksc": "Kaspersky Security Center",
    "awx": "Ansible AWX",
    "splunk": "Splunk Enterprise",
    "graylog": "Graylog",
    "netbox": "NetBox",
    "fleetdm": "Fleet",
}

INVENTORY_PRODUCT_LABELS = {
    **PRODUCT_LABELS,
    "veeam_enterprise_manager": "Veeam Backup Enterprise Manager",
}


def configure_inventory_parser(parser: argparse.ArgumentParser, *, product: str | None = None) -> None:
    parser.add_argument("-t", "--target", required=True, help="One explicit HTTP(S) endpoint or API base URL")
    if product == "veeam":
        parser.add_argument(
            "--surface",
            choices=("vbr", "enterprise-manager"),
            default="vbr",
            help="Select the direct VBR API (default) or Enterprise Manager API",
        )
    elif product == "splunk":
        parser.add_argument(
            "--surface",
            choices=("management", "web"),
            default="management",
            help="Select the Splunk listener explicitly",
        )
    parser.add_argument("--token-file", metavar="FILE", help="File containing one pre-issued API credential")
    parser.add_argument("--show-inventory", action="store_true", help="List visible object IDs, names and types")
    parser.add_argument("-u", "--username", help="Username for the selected API")
    parser.add_argument("-p", "--password", help="Password for the selected API")
    parser.add_argument("--defcreds", action="store_true", help="Check the product's weak/default credential pairs")
    parser.add_argument("--discover", action="store_true", help="Search accessible service objects for secrets")
    parser.add_argument("--discover-time", type=float, default=900.0, help="Total discovery time per target in seconds")
    if product == "ksc":
        parser.add_argument(
            "--account-type",
            choices=("internal", "windows"),
            default="internal",
            help="KSC account type (default: internal)",
        )
        parser.add_argument("--domain", help="Windows domain for --account-type windows")
    parser.add_argument("--timeout", type=float, default=5.0, help="Timeout per API request in seconds")
    parser.add_argument("--tls-ca", help="Trusted CA certificate bundle")
    parser.add_argument("--proxy", help="Proxy URL for this endpoint")
    parser.add_argument("--enum-cve", action="store_true", help="Compare product version with the offline catalog")
    parser.add_argument("-f", "--format", dest="output_format", choices=("txt", "json"), default="txt")
    parser.add_argument("-o", "--output", help="Create a new private report file")
    parser.add_argument("--no-color", action="store_true")
