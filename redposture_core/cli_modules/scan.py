"""CLI for service discovery across selected products."""

from __future__ import annotations

import argparse
from collections.abc import Callable

from .spray import _positive_float


def configure_scan_parser(
    parser: argparse.ArgumentParser,
    *,
    add_output_flags: Callable[..., None],
    add_log_flag: Callable[..., None],
    add_save_flag: Callable[..., None],
) -> None:
    add_output_flags(parser)
    parser.add_argument("-t", "--targets", required=True, help="URL, host:port, bare host, or target file.")
    parser.add_argument("--module", "--modules", dest="modules", required=True, help="Comma-separated modules or all.")
    parser.add_argument("--timeout", type=_positive_float, default=3.0)
    parser.add_argument("--retries", type=int, default=0)
    parser.add_argument("-w", "--workers", type=int, default=64)
    parser.add_argument("--proxy", help="Outbound proxy URL.")
    parser.add_argument("--module-config", help="Per-module transport settings, using the spray schema.")
    parser.add_argument("-f", "--format", dest="output_format", choices=("txt", "json"), default="txt")
    add_save_flag(parser, "Create a private discovery report.")
