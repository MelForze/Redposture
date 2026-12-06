"""Arguments for the bounded Wazuh live API audit."""

from __future__ import annotations

from argparse import ArgumentParser


def configure_wazuh_parser(parser: ArgumentParser) -> None:
    target = parser.add_argument_group("Target")
    target.add_argument(
        "-t", "--targets", required=True, help="Wazuh endpoint URL(s), comma-separated, or a target file"
    )
    target.add_argument(
        "--surface",
        choices=("auto", "manager", "indexer", "dashboard"),
        default="auto",
        help="Select a component explicitly when product identity is protected. Auto uses the given origin.",
    )
    auth = parser.add_argument_group("Authentication")
    auth.add_argument("-u", "--username", default=None, metavar="user")
    auth.add_argument("-p", "--password", default=None, metavar="password")
    auth.add_argument("--defcreds", action="store_true", help="Check known example/default and weak credential pairs")
    audit = parser.add_argument_group("Audit")
    audit.add_argument("--show-inventory", action="store_true", help="List accessible agent or index metadata")
    audit.add_argument(
        "--enum-cve", action="store_true", help="Compare confirmed Wazuh product versions with the shared CVE catalog"
    )
    audit.add_argument("--discover", action="store_true", help="Inspect accessible service configuration for secrets")
    audit.add_argument("--discover-time", type=float, default=900.0, help="Total discovery time per target in seconds")
    transport = parser.add_argument_group("Transport")
    transport.add_argument("--timeout", type=float, default=5.0)
    transport.add_argument("-w", "--workers", type=int, default=8)
    transport.add_argument("--insecure", action="store_true")
    transport.add_argument("--tls-ca")
    transport.add_argument("--proxy")
    output = parser.add_argument_group("Output")
    output.add_argument("-f", "--format", dest="output_format", choices=("txt", "json"), default="txt")
    output.add_argument("-o", "--output", help="Write report to a local file")
    output.add_argument("--no-color", action="store_true")


__all__ = ["configure_wazuh_parser"]
