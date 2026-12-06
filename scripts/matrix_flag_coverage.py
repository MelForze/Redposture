#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import re
import shlex
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from redposture_core.cli_modules.inventory import PRODUCT_LABELS  # noqa: E402


@dataclass(frozen=True)
class MatrixCase:
    kind: str
    module: str
    label: str
    expected_exit: str
    command_key: str
    tokens: tuple[str, ...]
    implicit_options: tuple[str, ...]


_COMMON_EXCLUDED_DESTS: dict[str, str] = {
    "enum_cve": "all audit modules are covered by the CVE resolver/property tests; representative real products run in run_real_cve_matrix.sh.",
    "help": "argparse built-in help is covered by CLI smoke tests, not by live lab cases.",
    "hosts": "target string aliases are unit-tested; live matrix uses -t/--targets target values.",
    "hosts_file": "target file ingestion is unit-tested; live matrix keeps targets inline for reproducibility.",
    "log": "log mirroring is unit-tested; matrix already captures stdout/stderr per label.",
    "no_color": "color/no-color rendering is unit-tested; JSON matrix artifacts do not need ANSI controls.",
    "profiles_file": "custom profile file parsing is covered by unit tests; live matrix uses built-in profiles.",
    "proxy": "shared proxy transport is covered by proxy-isolated extended labels, not repeated for every module.",
    "retries": "retry behavior is unit-tested; live lab services are deterministic.",
    "timeout": "timeout parsing is unit-tested and used in selected live Oracle cases.",
    "workers": "worker scheduling is unit-tested; live matrix uses representative concurrency only.",
}

_COMMAND_EXCLUDED_DESTS: dict[str, dict[str, str]] = {
    "scan": {
        "debug": "Discovery debug output is covered by tests/test_scan.py.",
        "targets": "Discovery target files, deduplication and port plans are covered by tests/test_scan.py.",
        "modules": "All registered discovery adapters and module selection are covered by tests/test_scan.py.",
        "module_config": "Scan reuses spray's strict transport configuration, covered by spray configuration tests.",
        "output_format": "Discovery TXT/JSON and interruption are covered by tests/test_scan.py.",
        "output": "Private discovery output and overwrite protection are covered by tests/test_scan.py.",
    },
    **{
        command: {
            "target": "Single-endpoint validation and pinned origin are covered by test_inventory_cli.py.",
            "token_file": "Test credentials are covered by the product adapter tests and test_inventory_cli.py.",
            "tls_ca": "The inventory commands use HttpSessionPool; CA wiring is covered by test_inventory_cli.py.",
            "output_format": "The inventory commands share the tested TXT and JSON renderer.",
            "output": "Exclusive private report creation is covered by test_inventory_cli.py.",
            **(
                {
                    "show_inventory": "Object paging and projection are covered by inventory adapter tests and test_inventory_adapter_catalogs.py.",
                    "username": "Explicit principal verification is covered by product adapter tests and test_inventory_credentials.py.",
                    "password": "Supplied password and empty-password handling are covered by inventory adapter and credential tests.",
                    "defcreds": "Per-pair isolation and full candidate iteration are covered by test_inventory_credentials.py.",
                    "discover": "Source traversal and shared streaming findings are covered by inventory adapter and discovery tests.",
                    "discover_time": "Shared target deadlines and incomplete-source reporting are covered by test_inventory_discovery.py.",
                }
            ),
            **(
                {
                    "account_type": "KSC internal/Windows wire auth and domain encoding are covered by test_inventory_ksc.py.",
                    "domain": "KSC domain/account-type validation is covered by test_inventory_ksc.py.",
                }
                if command == "ksc"
                else {}
            ),
        }
        for command in PRODUCT_LABELS
    },
    "wazuh": {
        "targets": "Wazuh runs in an independent product stand and in test_wazuh_http.py.",
        "surface": "Manager, Indexer and Dashboard are verified independently in the Wazuh stand.",
        "username": "Current caller identity is covered by test_wazuh_http.py and test_wazuh_dashboard_auth.py.",
        "password": "Supplied authentication, full pairs and principal mismatch are covered by test_wazuh_http.py.",
        "defcreds": "Per-pair Wazuh results are covered by test_wazuh_extended.py.",
        "show_inventory": "Agent paging and safe metadata are covered by test_wazuh_extended.py.",
        "discover": "Manager and Dashboard source/session readers are covered by test_wazuh_extended.py.",
        "discover_time": "Wazuh uses shared source deadline handling covered by test_inventory_discovery.py.",
        "insecure": "Self-signed TLS is used in the independent Wazuh stand.",
        "tls_ca": "Wazuh uses the same CA handling as other HttpSessionPool consumers.",
        "output_format": "TXT and JSON output are covered by test_wazuh_http.py.",
        "output": "Private report creation is covered by test_wazuh_http.py.",
    },
    "vmware": {
        "targets": "live target validation is covered by test_vmware_live.py; vendor lab acceptance is tracked separately.",
        "product": "exact API product shapes are covered by test_vmware_live.py.",
        "defcreds": "server SOAP credential attempts, isolation and output are covered by test_vmware_server_audit.py.",
        "username": "live API identity verification is covered by test_vmware_live.py.",
        "password": "live API identity verification is covered by test_vmware_live.py.",
        "insecure": "shared HTTP TLS transport is covered by HTTP client regressions.",
        "tls_ca": "shared HTTP TLS transport is covered by HTTP client regressions.",
        "enum_cve": "shared catalog integration is covered by VMware focused tests.",
        "inventory_file": "local inventory input is covered by test_vmware_inventory.py.",
        "input_format": "JSON, CSV and saved VMware exports are covered by test_vmware_inventory.py.",
        "asset": "the saved VMware export asset argument is covered by test_vmware_inventory.py.",
        "advisory_file": "offline advisory matching and input validation are covered by test_vmware_inventory.py.",
        "permissions_file": "the offline role and assignment export is covered by test_vmware_permissions.py.",
        "output_format": "offline TXT and JSON rendering are covered by test_vmware_inventory.py.",
        "output": "exclusive local report creation is covered by test_vmware_inventory.py.",
    },
    "spray": {
        "debug": "spray diagnostics are covered by focused tests rather than the product audit matrix.",
        "targets": "explicit URL/port and all-module expansion are covered by focused spray tests.",
        "modules": "the 25-module spray matrix is covered by focused tests.",
        "module_config": "auth/transport allowlisting is covered by focused spray tests.",
        "output_format": "spray TXT/JSON output is covered by focused tests.",
        "output": "0600 live output and replay are covered by focused spray tests.",
        "pairs": "pair parsing and real Kafka auth are covered by focused spray QA.",
        "users": "password-major user ordering is covered by focused spray tests.",
        "passwords": "password-major user ordering is covered by focused spray tests.",
        "tokens": "JWT/API token verification and real Keycloak auth are covered by focused spray QA.",
        "origin_rate": "per-origin pacing is covered by focused spray tests.",
        "account_interval": "per-account pacing is covered by focused spray tests.",
        "checkpoint": "private journal creation is covered by focused spray tests.",
        "resume": "interrupted-attempt and duplicate-free replay are covered by focused spray tests.",
    },
    "exporters collect": {
        "insecure": "verified HTTPS override is covered by parser and shared transport tests; the live exporter matrix uses HTTP.",
    },
    "exporters trigger": {
        "bind": "listener bind address is covered by listener unit tests; live matrix avoids host bind variability.",
        "cert_file": "TLS listener certificate wiring is unit-tested; live trigger coverage uses no-listen mode.",
        "check_credentials": "credential callback verification needs passive listener timing and is covered by trigger tests.",
        "blackbox_modules": "custom Blackbox module names depend on deployment config; override and query wiring are unit-tested.",
        "proxmox_modules": "custom Proxmox module names depend on deployment config; override and query wiring are unit-tested.",
        "mysql_auth_modules": "custom MySQL auth modules depend on deployment config; override and query wiring are unit-tested.",
        "json_modules": "custom JSON modules depend on deployment config; override and query wiring are unit-tested.",
        "elastic_auth_modules": "custom Elasticsearch auth modules depend on deployment config; override and query wiring are unit-tested.",
        "snmp_auth_modules": "custom SNMP auth profiles depend on deployment config; override and query wiring are unit-tested.",
        "ipmi_modules": "custom IPMI modules depend on deployment config; override and query wiring are unit-tested.",
        "key_file": "TLS listener key wiring is unit-tested with certificate handling.",
        "listen_seconds": "listener wait timing is covered by baseline trigger smoke and unit tests.",
        "with_listen": "baseline trigger case covers listener mode; extended cases focus no-listen flag combinations.",
        "tls_ca": "this matrix has no client-certificate exporter; parser and shared TLS paths are tested separately.",
        "tls_cert": "this matrix has no client-certificate exporter; parser and shared TLS paths are tested separately.",
        "tls_key": "this matrix has no client-certificate exporter; parser and shared TLS paths are tested separately.",
        "insecure": "this matrix has no untrusted-certificate exporter; shared transport tests cover verification policy.",
    },
    "postgres": {
        "os_shell": "interactive shell is intentionally excluded from non-interactive matrix.",
        "sql_shell": "interactive SQL shell is intentionally excluded from non-interactive matrix.",
    },
    "mongodb": {
        "nosql_shell": "interactive NoSQL shell is intentionally excluded from non-interactive matrix.",
    },
    "oracle": {
        "as_sysdba": "SYSDBA attach requires privileged lab setup and is covered by unit/privilege planner tests.",
        "delete": "destructive file delete is excluded from sequential matrix; file ops are covered by read/download cases.",
        "os_write": "server-side file write is excluded from regular matrix to keep Oracle lab idempotent.",
        "pass_list": "password list mode is covered together with spray/user-list behavior.",
        "reverse_shell": "reverse shell callbacks are intentionally excluded from matrix; controlled RCE readback is covered.",
        "reverse_shell_type": "reverse shell payload variants are excluded with reverse_shell.",
        "sid": "service-name connection is the primary Oracle lab path; SID probing is covered by sid-list enum.",
        "ssl_server_dn": "TCPS server DN verification requires profile-specific cert material and is unit-tested.",
        "user_list": "user-list mode is covered together with spray/pass-list behavior.",
        "wallet": "client wallet connection requires external wallet material; wallet search/extract is covered.",
    },
    "clickhouse": {
        "os_shell": "interactive OS shell is intentionally excluded from non-interactive matrix.",
        "sql_shell": "interactive SQL shell is intentionally excluded from non-interactive matrix.",
    },
    "consul": {
        "execute": "Consul execute is covered by focused execution regression and loopback tests; the regular matrix stays read-only.",
        "execute_timeout": "Consul execute timeout handling is covered by focused execution regression and loopback tests.",
        "execute_max_bytes": "Consul execute output bounds are covered by focused execution regression and loopback tests.",
        "delete": "destructive check deletion is unit-tested; matrix creates no persistent revshell checks.",
        "listen": "local reverse-shell listener is excluded from sequential matrix.",
        "revshell_check_id": "targeted revshell check IDs are excluded with revshell cleanup behavior.",
        "revshell_host": "reverse-shell listener host is excluded with revshell listener behavior.",
        "revshell_listen": "local reverse-shell listener is excluded from sequential matrix.",
        "revshell_payload": "custom revshell payload is excluded from non-destructive matrix.",
        "revshell_port": "reverse-shell listener port is excluded with revshell listener behavior.",
        "revshell": "script-check RCE is intentionally excluded from regular matrix.",
        "delete_revshell": "destructive check deletion is unit-tested; matrix creates no persistent revshell checks.",
    },
    "docker": {
        "tls_ca": "client-certificate success requires separate mTLS daemon; invalid pairing is covered.",
        "tls_key": "client key handling is covered by TLS pairing validation tests.",
    },
    "elastic": {
        "ca_file": "custom CA bundle loading is unit-tested; lab uses HTTP/basic-auth paths.",
    },
    "kubeapi": {
        "ca_file": "CA bundle loading is unit-tested; live lab uses self-signed certificates with default trust.",
        "exec_command": "pod exec is excluded from sequential matrix to avoid pod-name drift; resource visibility is covered.",
        "pod": "pod selector is only used by exec; selection is covered by the Kubernetes action tests.",
    },
    "keycloak": {
        "debug": "Verbose Keycloak diagnostics are covered by the focused loopback suite.",
        "targets": "Keycloak uses ephemeral URL targets in the focused loopback suite.",
        "out_targets": "Shared target exclusions are covered by common audit tests.",
        "ports": "Multi-port expansion is covered by common audit tests.",
        "port": "Keycloak runs on an ephemeral port in the focused loopback HTTP suite.",
        "output": "TXT/JSON file output is covered by the focused Keycloak suite.",
        "output_format": "TXT/JSON format is covered by the focused Keycloak suite.",
        "token": "Protected Admin API token checks run in the focused Keycloak suite.",
        "token_file": "Token-file redaction runs in the focused Keycloak suite.",
        "realm": "Realm URL-prefix and selection checks run in the focused Keycloak suite.",
        "enum_realms": "Bounded realm candidates run in the focused Keycloak suite.",
        "show_realms": "Admin realm inventory runs in the focused Keycloak suite.",
        "show_clients": "Admin client inventory runs in the focused Keycloak suite.",
        "discover": "Keycloak discovery has focused full-CLI HTTP and real-product checks; this sequential matrix has no Keycloak service.",
        "discover_time": "Keycloak discovery deadline parsing and bounded reader behavior run in the focused discovery suite.",
    },
    "jenkins": {
        "execute": "Jenkins execute is covered by focused execution regression and loopback tests; the regular matrix stays read-only.",
        "execute_timeout": "Jenkins execute timeout handling is covered by focused execution regression and loopback tests.",
        "execute_max_bytes": "Jenkins execute output bounds are covered by focused execution regression and loopback tests.",
        "discover": "Jenkins uses an ephemeral focused loopback stand; live discovery is covered there rather than in the Docker matrix.",
        "debug": "Jenkins diagnostics are covered by focused CLI and output tests.",
        "targets": "prefixed URL targets run in the focused Jenkins loopback suite.",
        "out_targets": "target exclusions are covered by the shared audit target tests.",
        "port": "explicit ports are covered by Jenkins plan and shared target tests.",
        "ports": "multi-port expansion is covered by shared audit target tests.",
        "output": "Jenkins TXT/JSON files are covered by focused CLI tests.",
        "output_format": "Jenkins TXT/JSON rendering is covered by focused CLI tests.",
        "username": "provided Jenkins credentials are checked in focused loopback tests.",
        "password": "provided Jenkins credentials are checked in focused loopback tests.",
        "api_token": "Jenkins API token identity verification is covered by focused loopback tests.",
        "api_token_file": "Jenkins API token file parsing is covered by focused tests.",
        "defcreds": "Jenkins weak-pair ordering and deduplication are covered by focused tests.",
        "show_jobs": "Jenkins job inventory is covered by focused loopback tests.",
        "show_builds": "Jenkins build inventory is covered by focused loopback tests.",
        "show_plugins": "Jenkins plugin inventory is covered by focused loopback tests.",
        "show_nodes": "Jenkins node inventory is covered by focused loopback tests.",
        "show_queue": "Jenkins queue inventory is covered by focused loopback tests.",
        "show_artifacts": "Jenkins artifact metadata is covered by focused loopback tests.",
    },
    "zookeeper": {
        "ca_file": "custom CA verification is covered by shared ZooKeeper TLS tests; the matrix uses default trust.",
    },
    "kafka": {
        "execute": "Kafka UI execute is covered by the focused Provectus UI execution suite; broker matrix cases remain read-only.",
        "execute_timeout": "Kafka UI execute timeout handling is covered by the focused Provectus UI execution suite.",
        "execute_max_bytes": "Kafka UI execute output bounds are covered by the focused Provectus UI execution suite.",
        "show_clusters": "Kafka UI inventory is covered by the focused loopback UI suite; the Docker matrix has broker endpoints only.",
        "show_brokers": "Kafka UI inventory is covered by the focused loopback UI suite; the Docker matrix has broker endpoints only.",
        "show_consumer_groups": "Kafka UI inventory is covered by the focused loopback UI suite; the Docker matrix has broker endpoints only.",
    },
    "keeper": {
        "ca_file": "Keeper and ZooKeeper share TLS validation; custom-CA handling is covered by the shared protocol tests.",
        "create_user": "account creation is mutating; unit tests and a separate opt-in real Keeper QA stand cover it.",
        "create_userpass": "account creation is mutating; unit tests and a separate opt-in real Keeper QA stand cover it.",
        "yes": "non-interactive account creation is mutating; unit tests and a separate opt-in real Keeper QA stand cover it.",
        "grant_admin": "admin grants are mutating; unit tests and a separate opt-in real Keeper QA stand cover them.",
        "clickhouse_host": "worker host override is used only by opt-in account creation and covered by its tests and QA stand.",
        "clickhouse_port": "worker port override is used only by opt-in account creation and covered by its tests and QA stand.",
        "clickhouse_cluster": "cluster selection for account creation is covered by unit tests and a separate opt-in QA stand.",
        "debug": "wrong-vendor and unconfirmed Keeper debug rendering is covered by focused unit tests.",
        "defcreds": "Keeper and ZooKeeper share the ordered digest verifier; parity is covered by focused unit tests.",
        "out_targets": "shared target exclusion is covered through ZooKeeper and common target-expansion tests.",
        "ports": "the Keeper lab uses comma-separated --port; the equivalent --ports action is covered by parser parity tests.",
        "probe_write": "the shared ephemeral write probe is exercised by ZooKeeper lab and Keeper parity unit tests.",
        "tls_cert": "Keeper and ZooKeeper share mTLS validation; certificate pairing is covered by shared tests.",
        "tls_key": "Keeper and ZooKeeper share mTLS validation; key pairing is covered by shared tests.",
    },
    "nexus": {
        "execute": "Nexus execute is covered by focused script API regression tests and the isolated execution stand; the regular matrix stays read-only.",
        "execute_timeout": "Nexus execute timeout handling is covered by focused script API regression tests.",
        "execute_max_bytes": "Nexus execute output bounds are covered by focused script API regression tests.",
    },
    "proxmox": {
        "vm": "The sequential API fixture has no running guest; guest selection is covered by focused Proxmox execution tests.",
        "node": "Guest node selection is covered by focused Proxmox execution tests; the sequential fixture has no running guest.",
        "execute": "Guest command execution requires a running QEMU or LXC guest and is covered by focused execution tests outside the API matrix.",
        "execute_timeout": "Guest execution timeout is covered by focused Proxmox execution tests.",
        "execute_max_bytes": "Guest output bounds are covered by focused Proxmox execution tests.",
    },
}


# Interactive sessions have a separate sequential real-stand campaign; they
# cannot be represented by run_case's non-interactive JSON result contract.
_COMMAND_EXCLUDED_DESTS["veeam"]["surface"] = (
    "Explicit VBR and Enterprise Manager selection is covered by tests/test_inventory_veeam_enterprise_manager.py."
)
_COMMAND_EXCLUDED_DESTS["splunk"]["surface"] = (
    "Explicit management/Web origins and owned Web sessions are covered by test_inventory_splunk.py."
)
for _command in ("consul", "jenkins", "jupyter", "kafka", "nexus", "nomad", "portainer"):
    _COMMAND_EXCLUDED_DESTS.setdefault(_command, {})["os_shell"] = (
        "Interactive OS shell is covered by tests/test_execute_os_shell.py and the dedicated isolated "
        "shell QA; it is excluded from this non-interactive JSON matrix, like PostgreSQL/ClickHouse shell."
    )
for _command in ("spark", "yarn"):
    _COMMAND_EXCLUDED_DESTS.setdefault(_command, {})["os_shell"] = (
        "Interactive OS shell is explicitly rejected because per-command results cannot be verified; "
        "tests/test_execute_os_shell.py checks that refusal without submitting work."
    )


# These are focused contract/loopback emulator mappings, not vendor stands.
# Keep destinations explicit so newly added flags still fail the static gate.
_FOCUSED_COMMON = frozenset(
    {
        "debug",
        "targets",
        "out_targets",
        "port",
        "ports",
        "output",
        "output_format",
        "token",
        "token_file",
        "discover_time",
        "discover_max_bytes",
        "tls_ca",
        "tls_cert",
        "tls_key",
        "discover",
    }
)
_FOCUSED_ACTIONS = {
    "elastic": frozenset({"show_capabilities", "endpoint", "dump"}),
    "spark": _FOCUSED_COMMON
    | {
        "show_workers",
        "show_apps",
        "probe_submit",
        "execute",
        "execute_timeout",
        "execute_max_bytes",
        "execute_worker_url",
    },
    "yarn": _FOCUSED_COMMON
    | {
        "show_apps",
        "show_nodes",
        "show_metrics",
        "probe_submit",
        "execute",
        "execute_timeout",
        "execute_max_bytes",
        "execute_node_url",
    },
    "portainer": _FOCUSED_COMMON
    | {
        "username",
        "password",
        "defcreds",
        "secure",
        "endpoints",
        "endpoint",
        "containers",
        "images",
        "networks",
        "volumes",
        "system",
        "container",
        "execute",
        "execute_timeout",
        "execute_max_bytes",
    },
    "vault": _FOCUSED_COMMON | {"defcreds", "show_mounts", "show_auth", "mount"},
    "nomad": _FOCUSED_COMMON
    | {
        "show_jobs",
        "show_nodes",
        "show_members",
        "namespace",
        "execute",
        "execute_timeout",
        "execute_max_bytes",
        "allocation",
        "task",
        "probe_submit",
    },
    "jupyter": _FOCUSED_COMMON
    | {
        "show_contents",
        "show_sessions",
        "show_kernels",
        "show_terminals",
        "path",
        "execute",
        "execute_timeout",
        "execute_max_bytes",
        "execute_via",
        "kernel",
    },
}
_FOCUSED_TESTS = (
    "tests/test_token_audit_modules.py",
    "tests/test_token_api_http_integration.py",
    "tests/test_nomad_jupyter_execute.py",
    "tests/test_execution_websocket.py",
    "tests/test_nomad_jupyter_execute_http.py",
    "tests/test_spark.py",
    "tests/test_spark_render_stage.py",
    "tests/test_spark_http_integration.py",
    "tests/test_yarn_module.py",
    "tests/test_yarn_http_integration.py",
    "tests/test_portainer.py",
    "tests/test_portainer_http.py",
    "tests/test_cluster_panel_integration.py",
    "tests/test_cluster_panel_fuzz.py",
    "tests/test_portainer_budget_regressions.py",
    "tests/test_portainer_render_contract.py",
    "tests/test_portainer_live_output.py",
)

# A separate binding keeps a new module's proof from changing the required
# evidence for existing token API modules.
_FOCUSED_MODULE_TESTS = {"elastic": ("tests/test_elastic_manual_endpoint_cli_runtime.py",)}
_ELASTIC_MANUAL_CLI_CASES = frozenset(
    {
        "test_real_cli_manual_dump_discover_uses_single_response_and_never_accepts_rejected_pair[False-json]",
        "test_real_cli_manual_dump_discover_uses_single_response_and_never_accepts_rejected_pair[False-txt]",
        "test_real_cli_manual_dump_discover_uses_single_response_and_never_accepts_rejected_pair[True-json]",
        "test_real_cli_manual_dump_discover_uses_single_response_and_never_accepts_rejected_pair[True-txt]",
        "test_real_cli_anonymous_show_capabilities_is_explicit_and_owned",
        "test_large_manual_secret_is_emitted_once_before_final_footer_with_full_value[json]",
        "test_large_manual_secret_is_emitted_once_before_final_footer_with_full_value[txt]",
    }
)


def _focused_evidence(path: Path) -> set[str]:
    try:
        cases = list(ET.parse(path).getroot().iter("testcase"))
    except (OSError, ET.ParseError):
        return set()
    if not cases or any(case.find(tag) is not None for case in cases for tag in ("failure", "error", "skipped")):
        return set()
    result = set()
    elastic_names = {
        str(case.get("name", ""))
        for case in cases
        if case.get("classname") == "tests.test_elastic_manual_endpoint_cli_runtime"
    }
    if _ELASTIC_MANUAL_CLI_CASES <= elastic_names:
        result.add("elastic")
    required = {
        "spark": (
            "test_real_http_spark_runner_prefix_tls_and_clean_saved_output[",
            "test_explicit_probe_real_http_keeps_create_payload_non_executable[",
        ),
        "yarn": (
            "test_runner_prefix_tls_discovery_inventory_and_plain_outputs[",
            "test_cli_probe_sends_only_application_id_allocation[",
        ),
        "portainer": (
            "test_real_portainer_auth_inventory_prefix_tls_and_clean_files[",
            "test_full_command_defcreds_stops_after_first_429",
            "test_real_spray_preserves_portainer_verifier_for_pairs_and_tokens[",
        ),
    }
    names = [str(case.get("name", "")) for case in cases]
    for module, prefixes in required.items():
        if all(any(name.startswith(prefix) for name in names) for prefix in prefixes):
            result.add(module)
    for module in _FOCUSED_ACTIONS:
        if module == "elastic":
            # A generic healthy Elastic endpoint never exercises a manual API
            # body, the rejected-pair boundary or explicit capability actions.
            continue
        if any(
            "test_real_http_runner_prefix_tls_token_inventory_and_discovery[" in str(case.get("name"))
            and re.search(r"(?:\[|-)" + module + r"(?:-|\])", str(case.get("name")))
            for case in cases
        ):
            if module in {"nomad", "jupyter"} and not any(
                str(case.get("name", "")).startswith("test_execute_http_contract[")
                and module in str(case.get("name", ""))
                for case in cases
            ):
                continue
            result.add(module)
    return result


def _logical_shell_lines(text: str) -> list[str]:
    lines: list[str] = []
    buffer = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.endswith("\\"):
            buffer += line[:-1].rstrip() + " "
            continue
        if buffer:
            line = buffer + line
            buffer = ""
        lines.append(line)
    if buffer:
        lines.append(buffer)
    return lines


def parse_matrix_cases(script_text: str) -> list[MatrixCase]:
    cases: list[MatrixCase] = []
    for line in _logical_shell_lines(script_text):
        try:
            parts = shlex.split(line)
        except ValueError:
            continue
        while parts and "=" in parts[0] and not parts[0].startswith("-"):
            parts = parts[1:]
        if not parts or parts[0] not in {"run_case", "run_text_case", "run_raw_case"}:
            continue
        if len(parts) < 5:
            continue
        kind, module, label, expected_exit = parts[:4]
        tokens = tuple(parts[4:])
        if not tokens:
            continue
        if tokens[0] == "exporters" and len(tokens) > 1:
            command_key = f"exporters {tokens[1]}"
        else:
            command_key = tokens[0]
        implicit: tuple[str, ...] = ()
        if kind == "run_case":
            implicit = ("--format", "--output")
        elif kind == "run_text_case":
            implicit = ("--output",)
        cases.append(
            MatrixCase(
                kind=kind,
                module=module,
                label=label,
                expected_exit=expected_exit,
                command_key=command_key,
                tokens=tokens,
                implicit_options=implicit,
            )
        )
    return cases


def _parser_map() -> dict[str, argparse.ArgumentParser]:
    from redposture_core.cli_args import build_parser

    root = build_parser()
    result: dict[str, argparse.ArgumentParser] = {}
    for action in root._actions:
        if not isinstance(action, argparse._SubParsersAction):
            continue
        for name, parser in action.choices.items():
            if name == "exporters":
                for child_action in parser._actions:
                    if not isinstance(child_action, argparse._SubParsersAction):
                        continue
                    for child_name, child_parser in child_action.choices.items():
                        result[f"exporters {child_name}"] = child_parser
            else:
                result[name] = parser
    return result


def _option_actions(parser: argparse.ArgumentParser) -> list[argparse.Action]:
    return [action for action in parser._actions if action.option_strings]


def _present_options(cases: list[MatrixCase]) -> dict[str, set[str]]:
    present: dict[str, set[str]] = {}
    for case in cases:
        options = present.setdefault(case.command_key, set())
        options.update(case.implicit_options)
        for token in case.tokens:
            if not token.startswith("-"):
                continue
            if token == "-":
                continue
            options.add(token.split("=", 1)[0])
    return present


def _read_status_labels(path: Path | None) -> set[str] | None:
    if path is None:
        return None
    labels: set[str] = set()
    with path.open(encoding="utf-8") as fh:
        header = fh.readline()
        _ = header
        for raw in fh:
            raw = raw.rstrip("\n")
            if not raw:
                continue
            parts = raw.split("\t")
            if len(parts) >= 2:
                labels.add(parts[1])
    return labels


def build_coverage_report(script_path: Path, *, status_file: Path | None = None) -> dict[str, Any]:
    script_text = script_path.read_text(encoding="utf-8")
    cases = parse_matrix_cases(script_text)
    focused_executed = _focused_evidence(status_file.parent / "focused-token-apis.xml") if status_file else set()
    focused: dict[str, list[dict[str, str]]] = {}
    labels = _read_status_labels(status_file)
    if labels is not None:
        cases = [case for case in cases if case.label in labels]
    present = _present_options(cases)
    parsers = _parser_map()
    missing: dict[str, list[dict[str, Any]]] = {}
    covered: dict[str, list[str]] = {}
    excluded: dict[str, list[dict[str, str]]] = {}

    for command_key, parser in sorted(parsers.items()):
        focused_tests = _FOCUSED_MODULE_TESTS.get(command_key, _FOCUSED_TESTS)
        focused_bound = all(test in script_text and (ROOT_DIR / test).is_file() for test in focused_tests)
        covered[command_key] = []
        excluded[command_key] = []
        command_present = present.get(command_key, set())
        command_exclusions = _COMMAND_EXCLUDED_DESTS.get(command_key, {})
        for action in _option_actions(parser):
            option_strings = tuple(action.option_strings)
            if any(option in command_present for option in option_strings):
                covered[command_key].extend(option_strings)
                continue
            if action.dest in _FOCUSED_ACTIONS.get(command_key, ()) and focused_bound:
                if status_file is None or command_key in focused_executed:
                    focused.setdefault(command_key, []).append(
                        {
                            "dest": action.dest,
                            "options": ",".join(option_strings),
                            "status": "planned" if status_file is None else "passed",
                            "kind": "focused contracts and loopback emulator (not vendor integration)",
                            "tests": ",".join(focused_tests),
                        }
                    )
                    continue
            reason = _COMMON_EXCLUDED_DESTS.get(action.dest) or command_exclusions.get(action.dest)
            if reason:
                excluded[command_key].append(
                    {
                        "dest": action.dest,
                        "options": ",".join(option_strings),
                        "reason": reason,
                    }
                )
                continue
            missing.setdefault(command_key, []).append(
                {
                    "dest": action.dest,
                    "options": list(option_strings),
                }
            )

    total_actions = 0
    for parser in parsers.values():
        total_actions += len(_option_actions(parser))
    total_covered = sum(len(values) for values in covered.values())
    report = {
        "matrix_script": str(script_path),
        "status_file": str(status_file) if status_file is not None else None,
        "case_count": len(cases),
        "commands": sorted(parsers),
        "covered_options": covered,
        "excluded_actions": excluded,
        "focused_actions": focused,
        "coverage_kind": "planned" if status_file is None else "executed",
        "missing_actions": missing,
        "summary": {
            "total_parser_actions": total_actions,
            "covered_option_strings": total_covered,
            "excluded_actions": sum(len(values) for values in excluded.values()),
            "missing_actions": sum(len(values) for values in missing.values()),
        },
    }
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Check lab matrix CLI flag coverage.")
    parser.add_argument("--matrix-script", default="scripts/run_lab_matrix_sequential.sh")
    parser.add_argument("--status-file")
    parser.add_argument("--out")
    args = parser.parse_args()

    status_file = Path(args.status_file) if args.status_file else None
    report = build_coverage_report(Path(args.matrix_script), status_file=status_file)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    if report["missing_actions"]:
        print(json.dumps(report["missing_actions"], indent=2, ensure_ascii=False), file=__import__("sys").stderr)
        return 1
    print(json.dumps(report["summary"], ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
