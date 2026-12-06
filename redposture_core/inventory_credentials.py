"""Explicit credential runs for the inventory API modules."""

from __future__ import annotations

from argparse import Namespace
from dataclasses import dataclass


@dataclass(frozen=True)
class InventoryCredential:
    username: str
    password: str
    source: str


# Weak/default pairs are opt-in. Vendor installation defaults are added per product.
_DEFAULT_PAIRS: dict[str, tuple[tuple[str, str], ...]] = {
    # Official single-node Docker examples plus opt-in weak pairs.
    "wazuh": (("wazuh-wui", "MyS3cr37P450r.*-"), ("wazuh", "wazuh"), ("admin", "SecretPassword"), ("admin", "admin")),
    "zabbix": (("Admin", "zabbix"), ("Admin", "admin"), ("admin", "admin"), ("admin", "password")),
    "veeam": (("administrator", "administrator"), ("admin", "admin"), ("admin", "password")),
    # Opt-in weak pairs, not vendor installation defaults.
    "ksc": (("Administrator", "admin"), ("Administrator", "password"), ("admin", "admin"), ("admin", "password")),
    "awx": (("admin", "admin"), ("admin", "password"), ("admin", "changeme")),
    "splunk": (("admin", "changeme"), ("admin", "admin"), ("admin", "password")),
    "graylog": (("admin", "admin"), ("admin", "password"), ("admin", "graylog")),
    "netbox": (("admin", "admin"), ("admin", "password"), ("admin", "netbox")),
    "fleetdm": (("admin@example.com", "admin"), ("admin@example.com", "password"), ("admin", "admin")),
}


def credential_runs(args: Namespace) -> tuple[InventoryCredential, ...]:
    username, password = getattr(args, "username", None), getattr(args, "password", None)
    defaults = bool(getattr(args, "defcreds", False))
    if (username is None) != (password is None):
        raise ValueError("--username and --password must be supplied together")
    if defaults and username is not None:
        raise ValueError("--defcreds cannot be combined with --username/--password")
    if getattr(args, "token_file", None) is not None and (defaults or username is not None):
        raise ValueError("select one authentication source: token file, supplied pair, or --defcreds")
    if username is not None:
        assert password is not None
        if not username or ":" in username or any(ord(char) < 32 or ord(char) == 127 for char in username):
            raise ValueError("username must be nonempty and cannot contain ':' or control characters")
        return (InventoryCredential(username, password, "provided"),)
    if defaults:
        pairs = _DEFAULT_PAIRS.get(args.command)
        if pairs is None:
            raise ValueError("--defcreds is unavailable for this API module")
        return tuple(InventoryCredential(user, secret, "default") for user, secret in pairs)
    return ()
