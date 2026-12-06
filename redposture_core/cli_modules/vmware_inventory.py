"""Arguments for VMware API audits and saved inventory review."""

from __future__ import annotations

from argparse import ArgumentParser

from ..vmware_inventory import VMWARE_EXPORT_FORMATS


def configure_vmware_inventory_parser(parser: ArgumentParser) -> None:
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--inventory-file", help="Local VMware inventory file")
    source.add_argument("-t", "--targets", help="VMware endpoint URLs, comma-separated, or a target file")
    live = parser.add_argument_group("Live API")
    live.add_argument("--product", choices=("auto", "vsphere"), default="auto", help="Server vSphere SOAP API")
    live.set_defaults(_vmware_server_only=True, discover=False, discover_time=900.0, api_token=None, api_version=None)
    live.add_argument("-u", "--username", help="API username")
    live.add_argument("-p", "--password", help="API password")
    live.add_argument("--defcreds", action="store_true", help="Check the built-in weak ESXi/vCenter credential pairs")
    live.add_argument("--timeout", type=float, default=5.0)
    live.add_argument("--retries", type=int, default=0)
    live.add_argument("-w", "--workers", type=int, default=64, help="Maximum concurrent API targets")
    live.add_argument("--insecure", action="store_true", help="Allow untrusted TLS certificates")
    live.add_argument("--tls-ca", help="CA file for TLS verification")
    live.add_argument("--proxy", help="Proxy URL for API transport")
    live.add_argument("--enum-cve", action="store_true", help="Compare confirmed products with the shared CVE catalog")
    parser.add_argument(
        "--input-format",
        choices=("json", "csv", *VMWARE_EXPORT_FORMATS),
        default="json",
        help="Inventory format",
    )
    parser.add_argument("--asset", help="Asset identifier for a saved VMware export or prefix for a vSphere host list")
    parser.add_argument("--advisory-file", help="Local JSON list of affected VMware product versions and builds")
    parser.add_argument("--permissions-file", help="Local JSON export of vSphere permissions or NSX role bindings")
    parser.add_argument(
        "-f", "--format", dest="output_format", choices=("txt", "json"), default="txt", help="Report format"
    )
    parser.add_argument("-o", "--output", "--save", help="Write the report to a local file")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors")
