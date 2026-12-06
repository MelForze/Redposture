"""Independent expected attributes, negative wire frames and quality comparison.

Shared by the opt-in localhost stand and ordinary pure tests. No QA artifact or
network/process execution is required to import this module.
"""

from __future__ import annotations

from collections import Counter

HOST = "127.0.0.1"
TARGET_COUNT = 504
PORTS = tuple(range(10000, 10000 + TARGET_COUNT))
VERSIONS = {
    "airflow": ("2.9.2",),
    "consul": ("1.18.1",),
    "docker": ("27.5.1",),
    "elastic": ("8.13.4",),
    "etcd": ("3.5.14",),
    "gitlab": ("17.3.1",),
    "grafana": ("11.0.0",),
    "jenkins": ("2.541.3",),
    "vault": ("1.21.0",),
    "nomad": ("1.10.1",),
    "jupyter": ("2.17.0",),
    "kubeapi": ("1.27.5",),
    "qdrant": ("1.15.5",),
    "rabbitmq": ("4.0.9",),
    "harbor": ("2.11.1",),
    "nexus": ("3.72.0",),
    "spark": ("3.5.6",),
    "yarn": ("3.3.6",),
    "portainer": ("2.39.7",),
    "mongodb": ("7.0.14",),
    "redis": ("7.0.3",),
    "keeper": ("24.8.14.39",),
    "zookeeper": ("3.9.5", "3.9.5-abc123"),
    "zabbix": ("7.4.2",),
    "veeam": ("13.1.2.57",),
    "ksc": ("17.0.0.3992",),
    "awx": ("24.6.1",),
    "splunk": ("9.2.2",),
    "graylog": ("6.1.2",),
    "netbox": ("4.5.3",),
    "fleetdm": ("4.70.0",),
    "vmware": ("8.0.3",),
    "wazuh": ("4.14.0",),
}
# Expected None in the Scan projection, not necessarily absent from every wire
# payload. Proxmox's detect stage does not invoke its auth/data version enricher.
ABSENT_VERSIONS = frozenset(
    {"clickhouse", "postgres", "grpc", "kafka", "keycloak", "minio", "docker-registry", "proxmox"}
)
VERSION_NOTES = {
    "nexus": {
        "wire_version": "3.72.0-04",
        "scan_version": "3.72.0",
        "reason": "existing release normalization; adapter retains raw_version separately",
    },
    "proxmox": {
        "wire_version": "8.2",
        "scan_version": None,
        "reason": "current detect-only projection; auth/data version enrichment is not run by Scan",
    },
}

# Only independently justified anonymous operational reads/denials. A public
# version-only document must not be used to manufacture a boolean.
AUTH = {
    "airflow": False,
    "docker": False,
    "jenkins": False,
    "keycloak": True,
    "vault": True,
    "nomad": True,
    "jupyter": False,
    "minio": True,
    "qdrant": False,
    "portainer": True,
    "redis": False,
    "postgres": True,
    "zabbix": True,
    "veeam": None,
    "ksc": None,
    "awx": True,
    "splunk": None,
    "graylog": None,
    "netbox": None,
    "fleetdm": None,
    "vmware": None,
}


def candidate_port_starts(*, start_port: int | None = None, count: int = TARGET_COUNT) -> tuple[int, ...]:
    """Deterministic candidates only; the owning stand performs atomic binds."""
    if type(count) is not int or not 1 <= count <= 65535:
        raise ValueError("invalid fixture port count")
    maximum_start = 65536 - count
    if start_port is not None:
        if type(start_port) is not int or not 1 <= start_port <= maximum_start:
            raise ValueError("fixture range exceeds TCP port bounds")
        return (start_port,)
    return tuple(range(10000, maximum_start + 1, count))


def negative_response(profile):
    if profile == "http_404":
        status, body, extra = 404, b"{}", b""
    elif profile == "generic_version_json":
        status, body, extra = 200, b'{"version":"99.0.0","name":"unrelated service"}', b""
    elif profile == "opaque_auth_wall":
        status, body, extra = 401, b'{"error":"Unauthorized"}', b'WWW-Authenticate: Basic realm="Restricted"\r\n'
    elif profile == "ssh_banner":
        return b"SSH-2.0-OpenSSH_9.9p2 quality-fixture\r\n"
    else:
        raise ValueError("unknown negative profile")
    return (
        f"HTTP/1.1 {status} QA\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n".encode()
        + extra
        + b"\r\n"
        + body
    )


def quality_result(manifest, report):
    expected = {(row["module"], row["host"], row["port"]) for row in manifest["expected"]}
    roots = [row for row in report.get("results", []) if row.get("check_kind") != "complementary"]
    found = Counter((row["module"], row["host"], row["port"]) for row in roots if row["status"] == "identified")
    observed = set(found)
    versions, auth, schema = [], [], []
    for row in roots:
        if row.get("status") != "identified" and (
            row.get("auth_required") is not None or row.get("version") is not None
        ):
            schema.append(
                {"module": row["module"], "port": row["port"], "reason": "unconfirmed_identity_carries_attributes"}
            )
        if row.get("auth_required") is not None and type(row["auth_required"]) is not bool:
            schema.append(
                {"module": row["module"], "port": row["port"], "field": "auth_required", "actual": row["auth_required"]}
            )
        if row.get("version") is not None and not isinstance(row["version"], str):
            schema.append(
                {"module": row["module"], "port": row["port"], "field": "version", "actual": repr(row["version"])[:100]}
            )
    for row in roots:
        key = row["module"], row["host"], row["port"]
        if key not in expected or row["status"] != "identified":
            continue
        product = row["module"]
        if product in VERSIONS and str(row.get("version") or "").removeprefix("v") not in VERSIONS[product]:
            versions.append({"key": key, "expected": VERSIONS[product], "actual": row.get("version")})
        elif product in ABSENT_VERSIONS and row.get("version") is not None:
            versions.append({"key": key, "expected": None, "actual": row.get("version")})
        if product in AUTH and row.get("auth_required") is not AUTH[product]:
            auth.append({"key": key, "expected": AUTH[product], "actual": row.get("auth_required")})
    target_profiles = {
        row["port"]: row["profile"] if row["product"] is None else row["product"] for row in manifest["targets"]
    }
    unknown: Counter[tuple[str, str, str]] = Counter()
    reasons: Counter[tuple[str, str]] = Counter()
    for row in roots:
        if row["status"] in {"unverified", "unavailable"}:
            unknown[(target_profiles.get(row["port"], "unplanned"), row["module"], row["status"])] += 1
            reasons[(row.get("reason_kind") or "unspecified", row["status"])] += 1
    duplicates = sorted((key, count) for key, count in found.items() if count > 1)
    planned = {
        (module, target["host"], target["port"]) for module in manifest["modules"] for target in manifest["targets"]
    }
    check_counts = Counter((row["module"], row["host"], row["port"]) for row in roots)
    return {
        "kind": "wire_mocks_not_real_products",
        "expected_count": len(expected),
        "found_count": len(observed),
        "expected_checks": len(planned),
        "reported_checks": report.get("checks"),
        "root_rows": len(roots),
        "found": sorted(observed),
        "missing": sorted(expected - observed),
        "extra": sorted(observed - expected),
        "duplicates": duplicates,
        "missing_check_rows": sorted(planned - set(check_counts)),
        "unexpected_check_rows": sorted(set(check_counts) - planned),
        "duplicate_check_rows": sorted((key, count) for key, count in check_counts.items() if count > 1),
        "schema_mismatches": schema,
        "version_mismatches": versions,
        "auth_mismatches": auth,
        "unknown_by_profile_module_status": [[*key, count] for key, count in sorted(unknown.items())],
        "unknown_reason_counts": [[*key, count] for key, count in sorted(reasons.items())],
        "complete": report.get("complete") is True,
    }
