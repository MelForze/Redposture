"""Offline CVE enumeration for confirmed audit services.

The runtime deliberately performs no network I/O here.  The bundled catalog is
reviewed and shipped with Redposture so a scan never discloses product/version
fingerprints to a third-party vulnerability service.
"""

from __future__ import annotations

import json
import re
from calendar import monthrange
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import date, datetime, timezone
from functools import lru_cache
from importlib.resources import files
from typing import Any


class CveCatalogError(ValueError):
    """The bundled CVE catalog is missing or violates its schema."""


@dataclass(frozen=True)
class DetectedProduct:
    product_key: str
    name: str
    version: str | None
    confidence: str = "confirmed"
    component_id: str | None = None
    component_kind: str | None = None
    parent_product: str | None = None
    scope: str | None = None

    def component_fields(self) -> dict[str, Any]:
        if self.component_id is None:
            return {}
        return {
            "component_id": self.component_id,
            "component_kind": self.component_kind,
            "parent_product": self.parent_product,
            "scope": self.scope,
        }

    def to_dict(self) -> dict[str, Any]:
        normalized = normalized_version_text(self.version, product_key=self.product_key)
        return {
            "product_key": self.product_key,
            "name": self.name,
            "version": self.version,
            "normalized_version": normalized,
            "confidence": self.confidence,
            **self.component_fields(),
        }


ProductResolver = Callable[[Mapping[str, Any]], list[DetectedProduct]]


@dataclass(frozen=True)
class CveCatalog:
    version: str
    entries: tuple[dict[str, Any], ...]
    product_advisories: tuple[dict[str, Any], ...] = ()


_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_VECTOR_REQUIRED = ("AV:N", "UI:N")
_ALLOWED_PRIVILEGES_REQUIRED = {"N", "L"}
_ALLOWED_IMPACTS = {
    "rce",
    "command_execution",
    "auth_bypass",
    "account_takeover",
    "file_read",
    "file_write",
    "ssrf",
    "data_disclosure",
}
_VERSION_TOKEN_RE = re.compile(r"^(?:v)?(\d+(?:[._]\d+){1,5})(.*)$", re.IGNORECASE)
_MINIO_RELEASE_RE = re.compile(
    r"(?:RELEASE[.-])?(\d{4})[-_.](\d{2})[-_.](\d{2})T(\d{2})[-_.:](\d{2})[-_.:](\d{2})Z", re.I
)
_PRERELEASE_RE = re.compile(r"^[-_.]?(dev|alpha|a|beta|b|rc|pre|preview)(?:[-_.]?(\d+))?", re.IGNORECASE)
_ORACLE_RELEASE_RE = re.compile(r"^(?:v)?(\d{2})c$", re.IGNORECASE)
_IGNORED_VERSION_SUFFIX_RE = re.compile(
    r"^(?:\+[0-9A-Za-z.-]+|-(?:ce|ee)(?:\.[0-9A-Za-z.-]+)?|\s+.*|\s*\(.*\))$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class _ParsedVersion:
    numbers: tuple[int, ...]
    prerelease: tuple[int, int] | None = None
    security_revision: int = 0


def _catalog_path() -> Any:
    return files("redposture_core").joinpath("data/cve_catalog.json")


def _nonempty_text(value: Any, field: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise CveCatalogError(f"CVE catalog field {field!r} must be non-empty")
    return text


def _validate_range(item: Any, cve_id: str) -> dict[str, Any]:
    if not isinstance(item, dict):
        raise CveCatalogError(f"{cve_id}: affected range must be an object")
    if not any(item.get(key) is not None for key in ("introduced", "fixed", "last_affected")):
        raise CveCatalogError(f"{cve_id}: affected range has no boundary")
    scheme = str(item.get("scheme") or "numeric").strip().lower()
    if scheme not in {"numeric", "minio_release", "oracle", "grafana_security"}:
        raise CveCatalogError(f"{cve_id}: unsupported version scheme {scheme!r}")
    if item.get("fixed") is not None and item.get("last_affected") is not None:
        raise CveCatalogError(f"{cve_id}: affected range cannot contain both fixed and last_affected")
    parsed: dict[str, _ParsedVersion] = {}
    for boundary in ("introduced", "fixed", "last_affected"):
        raw = item.get(boundary)
        if raw is None:
            continue
        value = _parse_version(str(raw), scheme)
        if value is None:
            raise CveCatalogError(f"{cve_id}: invalid {boundary} version {raw!r}")
        parsed[boundary] = value
    if "introduced" in parsed and "fixed" in parsed and _compare_versions(parsed["introduced"], parsed["fixed"]) >= 0:
        raise CveCatalogError(f"{cve_id}: introduced version must be lower than fixed version")
    if (
        "introduced" in parsed
        and "last_affected" in parsed
        and _compare_versions(parsed["introduced"], parsed["last_affected"]) > 0
    ):
        raise CveCatalogError(f"{cve_id}: introduced version must not exceed last_affected")
    normalized = dict(item)
    normalized["scheme"] = scheme
    return normalized


def _affected_ranges_overlap(left: Mapping[str, Any], right: Mapping[str, Any]) -> bool:
    """Return whether two inclusive-lower ranges share at least one version."""
    left_scheme = str(left.get("scheme") or "numeric")
    right_scheme = str(right.get("scheme") or "numeric")
    if left_scheme != right_scheme:
        return False

    def boundary(item: Mapping[str, Any], name: str) -> _ParsedVersion | None:
        raw = item.get(name)
        return _parse_version(str(raw), left_scheme) if raw is not None else None

    left_lower = boundary(left, "introduced")
    right_lower = boundary(right, "introduced")
    lower = left_lower
    if lower is None or (right_lower is not None and _compare_versions(right_lower, lower) > 0):
        lower = right_lower

    left_upper_name = "fixed" if left.get("fixed") is not None else "last_affected"
    right_upper_name = "fixed" if right.get("fixed") is not None else "last_affected"
    left_upper = boundary(left, left_upper_name)
    right_upper = boundary(right, right_upper_name)
    upper = left_upper
    upper_exclusive = left_upper_name == "fixed"
    if upper is None or (right_upper is not None and _compare_versions(right_upper, upper) < 0):
        upper = right_upper
        upper_exclusive = right_upper_name == "fixed"
    elif right_upper is not None and _compare_versions(right_upper, upper) == 0:
        upper_exclusive = upper_exclusive or right_upper_name == "fixed"

    if lower is None or upper is None:
        return True
    comparison = _compare_versions(lower, upper)
    return comparison < 0 or (comparison == 0 and not upper_exclusive)


def _validate_entry(raw: Any, seen: set[tuple[str, str]], *, product_advisory: bool = False) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise CveCatalogError("CVE catalog entry must be an object")
    cve_id = _nonempty_text(raw.get("id"), "id").upper()
    product = _nonempty_text(raw.get("product"), "product")
    if not _CVE_RE.fullmatch(cve_id):
        raise CveCatalogError(f"invalid CVE identifier: {cve_id}")
    key = (cve_id, product)
    if key in seen:
        raise CveCatalogError(f"duplicate CVE/product entry: {cve_id}/{product}")
    seen.add(key)
    advisory_scope = raw.get("advisory_scope")
    scopes = {
        "awx": {"network"},
        "ksc": {"local_component"},
        "ksc_network_agent_windows": {"local_component"},
        "ksc_windows_installer": {"installer"},
        "ksc_web_console": {"installer", "component_dos"},
    }
    if product_advisory:
        if not isinstance(advisory_scope, str) or advisory_scope not in scopes.get(product, set()):
            raise CveCatalogError(f"{cve_id}: invalid product advisory scope")
    elif advisory_scope is not None:
        raise CveCatalogError(f"{cve_id}: product advisories must use their separate catalog section")
    severity = _nonempty_text(raw.get("severity"), "severity").upper()
    score = raw.get("score")
    allowed_severities = {"MEDIUM", "HIGH", "CRITICAL"} if product_advisory else {"HIGH", "CRITICAL"}
    if (
        severity not in allowed_severities
        or not isinstance(score, (int, float))
        or isinstance(score, bool)
        or not (4.0 if product_advisory else 7.0) <= float(score) <= 10.0
    ):
        policy = "Medium/High/Critical product advisory" if product_advisory else "High/Critical"
        raise CveCatalogError(f"{cve_id}: only {policy} scores are allowed")
    if (
        (severity == "MEDIUM" and float(score) >= 7.0)
        or (severity == "HIGH" and not 7 <= float(score) < 9.0)
        or (severity == "CRITICAL" and float(score) < 9.0)
    ):
        raise CveCatalogError(f"{cve_id}: severity does not match the CVSS score")
    vector = _nonempty_text(raw.get("vector"), "vector").upper()
    if not vector.startswith(("CVSS:4.0/", "CVSS:3.1/", "CVSS:3.0/")):
        raise CveCatalogError(f"{cve_id}: unsupported CVSS vector version")
    vector_parts = vector.split("/")
    local_advisory = product_advisory and advisory_scope in {"local_component", "installer"}
    required_vector = (
        ("AV:L", "UI:R" if advisory_scope == "installer" else "UI:N") if local_advisory else _VECTOR_REQUIRED
    )
    if not all(metric in vector_parts for metric in required_vector):
        raise CveCatalogError(f"{cve_id}: vector must contain {' and '.join(required_vector)}")
    privilege_metrics = [part for part in vector_parts if part.startswith("PR:")]
    privilege = privilege_metrics[0].removeprefix("PR:") if len(privilege_metrics) == 1 else ""
    privileged_exceptions = {"CVE-2026-77124": "nexus:script:*:run", "CVE-2026-10748": "nx-licensing-create"}
    if privilege not in _ALLOWED_PRIVILEGES_REQUIRED and not (
        privilege == "H"
        and product == "nexus_repository"
        and raw.get("required_permission") == privileged_exceptions.get(cve_id)
    ):
        raise CveCatalogError(f"{cve_id}: unsupported privilege requirement")
    impact = _nonempty_text(raw.get("impact"), "impact").lower()
    if impact not in _ALLOWED_IMPACTS | ({"privilege_escalation", "denial_of_service"} if product_advisory else set()):
        raise CveCatalogError(f"{cve_id}: unsupported impact {impact!r}")
    ranges = raw.get("affected")
    if not isinstance(ranges, list) or not ranges:
        raise CveCatalogError(f"{cve_id}: at least one affected range is required")
    references = raw.get("references")
    if (
        not isinstance(references, list)
        or not references
        or not all(str(ref).startswith("https://") for ref in references)
    ):
        raise CveCatalogError(f"{cve_id}: HTTPS references are required")
    validated_ranges = [_validate_range(item, cve_id) for item in ranges]
    coverage = raw.get("version_coverage", "ranges")
    if not isinstance(coverage, str) or coverage not in {"ranges", "reviewed_releases_only"}:
        raise CveCatalogError(f"{cve_id}: invalid version coverage")
    if raw.get("version_coverage") == "reviewed_releases_only" and not product_advisory:
        raise CveCatalogError(f"{cve_id}: reviewed-only releases require product advisory scope")
    unaffected = raw.get("known_unaffected", [])
    if not isinstance(unaffected, list) or (unaffected and not product_advisory):
        raise CveCatalogError(f"{cve_id}: invalid known-unaffected evidence")
    validated_unaffected = [_validate_range(item, cve_id) for item in unaffected]
    if any(_affected_ranges_overlap(a, b) for a in validated_ranges for b in validated_unaffected):
        raise CveCatalogError(f"{cve_id}: affected and known-unaffected evidence conflict")
    range_keys = [json.dumps(item, sort_keys=True, separators=(",", ":")) for item in validated_ranges]
    if len(range_keys) != len(set(range_keys)):
        raise CveCatalogError(f"{cve_id}: duplicate affected range")
    for index, left in enumerate(validated_ranges):
        for right in validated_ranges[index + 1 :]:
            if _affected_ranges_overlap(left, right):
                raise CveCatalogError(f"{cve_id}: affected ranges must not overlap")
    verified_at = _nonempty_text(raw.get("verified_at"), "verified_at")
    try:
        date.fromisoformat(verified_at)
    except ValueError as exc:
        raise CveCatalogError(f"{cve_id}: verified_at must use YYYY-MM-DD") from exc
    if type(raw.get("unknown_version_candidate", False)) is not bool:
        raise CveCatalogError(f"{cve_id}: unknown_version_candidate must be boolean")
    published_at = raw.get("published_at")
    if published_at is not None:
        if not isinstance(published_at, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", published_at):
            raise CveCatalogError(f"{cve_id}: published_at must use YYYY-MM-DD")
        try:
            date.fromisoformat(published_at)
        except ValueError as exc:
            raise CveCatalogError(f"{cve_id}: published_at must use YYYY-MM-DD") from exc
    if raw.get("unknown_version_candidate") is True and (
        published_at is None
        or impact != "rce"
        or privilege != "N"
        or "AV:N" not in vector_parts
        or "UI:N" not in vector_parts
    ):
        raise CveCatalogError(f"{cve_id}: unknown-version candidate requires dated unauthenticated network RCE")
    if "component" in raw:
        component = raw["component"]
        if (
            not isinstance(component, dict)
            or set(component) != {"id", "kind", "parent_product"}
            or not all(isinstance(component.get(k), str) for k in component)
            or component.get("kind")
            not in {"plugin", "extension", "runtime", "provider", "module", "application", "library"}
            or not re.fullmatch(r"[A-Za-z0-9_.@/+-]+", str(component.get("id") or ""))
            or not re.fullmatch(r"[a-z][a-z0-9_]*", str(component.get("parent_product") or ""))
            or component.get("parent_product") == product
        ):
            raise CveCatalogError(f"{cve_id}: invalid component identity")
    entry = dict(raw)
    entry.update(
        {
            "id": cve_id,
            "product": product,
            "severity": severity,
            "score": float(score),
            "vector": vector,
            "privileges_required": privilege,
            "impact": impact,
            "affected": validated_ranges,
            "title": _nonempty_text(raw.get("title"), "title"),
            "references": [str(ref) for ref in references],
            "verified_at": verified_at,
        }
    )
    return entry


@lru_cache(maxsize=1)
def load_catalog() -> CveCatalog:
    try:
        raw = json.loads(_catalog_path().read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CveCatalogError(f"failed to load bundled CVE catalog: {exc}") from exc
    if not isinstance(raw, dict):
        raise CveCatalogError("CVE catalog root must be an object")
    if raw.get("schema_version") != 1:
        raise CveCatalogError("unsupported CVE catalog schema version")
    version = _nonempty_text(raw.get("catalog_version"), "catalog_version")
    entries_raw = raw.get("entries")
    if not isinstance(entries_raw, list):
        raise CveCatalogError("CVE catalog entries must be a list")
    seen: set[tuple[str, str]] = set()
    entries = tuple(_validate_entry(item, seen) for item in entries_raw)
    advisories_raw = raw.get("product_advisories", [])
    if not isinstance(advisories_raw, list):
        raise CveCatalogError("CVE product advisories must be a list")
    advisories = tuple(_validate_entry(item, seen, product_advisory=True) for item in advisories_raw)
    return CveCatalog(version=version, entries=entries, product_advisories=advisories)


def _clean_version(value: Any) -> str | None:
    if not isinstance(value, (str, int, float)):
        return None
    text = str(value).strip()
    return text if text and text != "-" else None


def _numeric_version(value: str) -> tuple[int, ...] | None:
    parsed = _parse_numeric_version(value)
    return parsed.numbers if parsed is not None else None


def _parse_numeric_version(value: str) -> _ParsedVersion | None:
    match = _VERSION_TOKEN_RE.match(value.strip())
    if not match:
        return None
    numbers = tuple(int(part) for part in re.split(r"[._]", match.group(1)))
    suffix = match.group(2)
    if not suffix:
        return _ParsedVersion(numbers)
    prerelease_match = _PRERELEASE_RE.match(suffix)
    if prerelease_match:
        remainder = suffix[prerelease_match.end() :]
        if remainder and not (remainder.startswith("+") or _IGNORED_VERSION_SUFFIX_RE.fullmatch(remainder)):
            return None
        stage = prerelease_match.group(1).lower()
        stage_rank = 0 if stage == "dev" else 1 if stage in {"alpha", "a"} else 2 if stage in {"beta", "b"} else 3
        return _ParsedVersion(numbers, (stage_rank, int(prerelease_match.group(2) or 0)))
    if re.fullmatch(r"-\d+", suffix):
        return _ParsedVersion((*numbers, int(suffix[1:])))
    if _IGNORED_VERSION_SUFFIX_RE.fullmatch(suffix):
        return _ParsedVersion(numbers)
    return None


def _minio_version(value: str) -> tuple[int, ...] | None:
    match = _MINIO_RELEASE_RE.fullmatch(value.strip())
    if not match:
        return None
    parts = tuple(int(part) for part in match.groups())
    try:
        datetime(parts[0], parts[1], parts[2], parts[3], parts[4], parts[5])
    except ValueError:
        return None
    return parts


def normalize_version(value: str, scheme: str = "numeric") -> tuple[int, ...] | None:
    parsed = _parse_version(value, scheme)
    return parsed.numbers if parsed is not None else None


def _parse_version(value: str, scheme: str) -> _ParsedVersion | None:
    if scheme == "grafana_security":
        match = re.fullmatch(r"(\d+(?:\.\d+){1,5})(?:\+security-(\d+))?", value.strip(), re.I)
        if match is None:
            return None
        return _ParsedVersion(
            tuple(int(part) for part in match.group(1).split(".")), security_revision=int(match.group(2) or 0)
        )
    if scheme == "minio_release":
        numbers = _minio_version(value)
        return _ParsedVersion(numbers) if numbers is not None else None
    if scheme == "oracle":
        oracle_release = _ORACLE_RELEASE_RE.fullmatch(value.strip())
        if oracle_release:
            return _ParsedVersion((int(oracle_release.group(1)), 0, 0, 0, 0))
    return _parse_numeric_version(value)


def _compare_versions(left: _ParsedVersion, right: _ParsedVersion) -> int:
    width = max(len(left.numbers), len(right.numbers))
    lhs = left.numbers + (0,) * (width - len(left.numbers))
    rhs = right.numbers + (0,) * (width - len(right.numbers))
    numeric_result = (lhs > rhs) - (lhs < rhs)
    if numeric_result:
        return numeric_result
    if left.prerelease is None and right.prerelease is None:
        return (left.security_revision > right.security_revision) - (left.security_revision < right.security_revision)
    if left.prerelease is None:
        return 1
    if right.prerelease is None:
        return -1
    return (left.prerelease > right.prerelease) - (left.prerelease < right.prerelease)


def version_in_range(version: str, affected: Mapping[str, Any]) -> bool | None:
    scheme = str(affected.get("scheme") or "numeric")
    parsed = _parse_version(version, scheme)
    if parsed is None:
        return None
    introduced_raw = affected.get("introduced")
    fixed_raw = affected.get("fixed")
    last_raw = affected.get("last_affected")
    introduced = _parse_version(str(introduced_raw), scheme) if introduced_raw is not None else None
    fixed = _parse_version(str(fixed_raw), scheme) if fixed_raw is not None else None
    last = _parse_version(str(last_raw), scheme) if last_raw is not None else None
    if introduced_raw is not None and introduced is None:
        return None
    if fixed_raw is not None and fixed is None:
        return None
    if last_raw is not None and last is None:
        return None
    if introduced is not None and _compare_versions(parsed, introduced) < 0:
        return False
    if fixed is not None and _compare_versions(parsed, fixed) >= 0:
        return False
    if last is not None and _compare_versions(parsed, last) > 0:
        return False
    return True


def normalized_version_text(value: str | None, *, product_key: str) -> str | None:
    if not value:
        return None
    scheme = _version_scheme(product_key)
    parsed = _parse_version(value, scheme)
    if parsed is None:
        return None
    if scheme == "minio_release":
        return str(value).strip()
    base = ".".join(str(part) for part in parsed.numbers)
    if parsed.prerelease is None:
        return base
    stage = {0: "dev", 1: "alpha", 2: "beta", 3: "rc"}[parsed.prerelease[0]]
    return f"{base}-{stage}{parsed.prerelease[1]}"


def _version_scheme(product_key: str) -> str:
    if product_key == "minio":
        return "minio_release"
    if product_key == "oracle_database":
        return "oracle"
    return "numeric"


def _product(product_key: str, name: str, version: Any, *, confidence: str = "confirmed") -> DetectedProduct:
    return DetectedProduct(product_key, name, _clean_version(version), confidence)


def _nested_version(payload: Mapping[str, Any], field: str, *keys: str) -> str | None:
    value = payload.get(field)
    if not isinstance(value, Mapping):
        return None
    for key in keys:
        version = _clean_version(value.get(key))
        if version:
            return version
    return None


def resolve_products(module: str, payload: Mapping[str, Any]) -> list[DetectedProduct]:
    module = str(module).strip().lower()
    if module == "wazuh":
        selected = {
            "wazuh.manager": ("wazuh_manager", "Wazuh Manager", "product_version"),
            "wazuh.dashboard": ("wazuh_dashboard", "Wazuh Dashboard", "product_version"),
            "opensearch": ("opensearch", "OpenSearch backend", "opensearch_version"),
        }.get(str(payload.get("product") or ""))
        return [_product(selected[0], selected[1], payload.get(selected[2]))] if selected else []
    if payload.get("surface") == "ui":
        product_key = str(payload.get("ui_product") or "")
        from .web_panels import UI_PRODUCTS

        if product_key not in UI_PRODUCTS:
            return []
        ui = payload.get("ui")
        version = ui.get("version") if isinstance(ui, Mapping) else None
        return [_product(product_key, UI_PRODUCTS[product_key], version)]
    version_fields: dict[str, tuple[str, str, str]] = {
        "airflow": ("apache_airflow", "Apache Airflow", "version"),
        "clickhouse": ("clickhouse", "ClickHouse", "server_version"),
        "consul": ("hashicorp_consul", "HashiCorp Consul", "version"),
        "docker": ("docker_engine", "Docker Engine", "server_version"),
        "etcd": ("etcd", "etcd", "server_version"),
        "gitlab": ("gitlab", "GitLab", "version"),
        "grafana": ("grafana", "Grafana", "server_version"),
        "keycloak": ("keycloak", "Keycloak", "version"),
        "jenkins": ("jenkins", "Jenkins", "version"),
        "vault": ("hashicorp_vault", "HashiCorp Vault", "version"),
        "nomad": ("hashicorp_nomad", "HashiCorp Nomad", "version"),
        "spark": ("apache_spark", "Apache Spark", "version"),
        "yarn": ("apache_hadoop_yarn", "Hadoop YARN ResourceManager", "version"),
        "portainer": ("portainer", "Portainer", "version"),
        "jupyter": ("jupyter_server", "Jupyter Server", "version"),
        "kubeapi": ("kubernetes", "Kubernetes", "version"),
        "minio": ("minio", "MinIO", "version"),
        "mongodb": ("mongodb", "MongoDB", "server_version"),
        "oracle": ("oracle_database", "Oracle Database", "server_version"),
        "postgres": ("postgresql", "PostgreSQL", "server_version"),
        "proxmox": ("proxmox_ve", "Proxmox VE", "version"),
        "qdrant": ("qdrant", "Qdrant", "version"),
        "rabbitmq": ("rabbitmq", "RabbitMQ", "version"),
    }
    if module in version_fields:
        key, name, field = version_fields[module]
        if module in {"vault", "nomad"}:
            enterprise = payload.get("enterprise")
            if enterprise is True:
                key += "_enterprise"
                name += " Enterprise"
            elif enterprise is not False and payload.get(field):
                key += "_edition_unknown"
        version_products = [_product(key, name, payload.get(field))]
        if module == "jenkins":
            plugins = payload.get("plugins")
            if isinstance(plugins, list):
                for plugin in plugins:
                    if not isinstance(plugin, Mapping):
                        continue
                    plugin_version = plugin.get("version")
                    if (
                        plugin.get("short_name") == "allure-jenkins-plugin"
                        and isinstance(plugin_version, str)
                        and normalize_version(plugin_version) is not None
                        and plugin.get("active") is not False
                    ):
                        version_products.append(
                            _product("jenkins_plugin_allure", "Jenkins Allure Plugin", plugin_version)
                        )
                wso2 = next(
                    (
                        plugin
                        for plugin in plugins
                        if isinstance(plugin, Mapping)
                        and plugin.get("short_name") == "wso2id-oauth"
                        and plugin.get("active") is not False
                    ),
                    None,
                )
                if wso2 is not None:
                    version_products.append(
                        _product("jenkins_plugin_wso2id_oauth", "Jenkins WSO2 Oauth Plugin", wso2.get("version"))
                    )
                elif isinstance(payload.get("plugins_count"), int) and payload["plugins_count"] > len(plugins):
                    # The UI inventory was capped; absence from this page is not
                    # evidence that the plugin is absent from the controller.
                    version_products.append(
                        _product(
                            "jenkins_plugin_wso2id_oauth", "Jenkins WSO2 Oauth Plugin", None, confidence="inferred"
                        )
                    )
            else:
                version_products.append(
                    _product("jenkins_plugin_wso2id_oauth", "Jenkins WSO2 Oauth Plugin", None, confidence="inferred")
                )
        if module == "grafana":
            server_version = _clean_version(payload.get(field))
            parsed_server = normalize_version(server_version) if server_version is not None else None
            if (
                parsed_server is not None
                and parsed_server[0] == 12
                and str(payload.get("edition") or "").lower() != "oss"
            ):
                version_products.append(_product("grafana_enterprise", "Grafana Enterprise", payload.get(field)))
            renderer_version = _clean_version(payload.get("renderer_plugin_version"))
            if renderer_version is not None:
                version_products.append(_product("grafana_image_renderer", "Grafana Image Renderer", renderer_version))
        from .cve_components import component_inventory

        for component in component_inventory(module, payload)["components"]:
            component_key = component["product_key"]
            if not component_key:
                continue
            if component.get("conflict"):
                version_products = [p for p in version_products if p.product_key != component_key]
                if not any(p.product_key == component_key and p.version is None for p in version_products):
                    version_products.append(_product(component_key, component["id"], None, confidence="inferred"))
                continue
            if module == "jenkins" and component["enabled"] is False:
                version_products = [p for p in version_products if p.product_key != component_key]
                continue
            if any(
                p.product_key == component_key and p.version == component["version"] and p.confidence == "confirmed"
                for p in version_products
            ):
                continue
            # Full CVE inventory may include a plugin beyond a UI's display
            # limit. Its own observed version supersedes an inferred presence.
            version_products = [p for p in version_products if p.product_key != component_key]
            version_products.append(_product(component_key, component["id"], component["version"]))
        return version_products
    if module == "elastic":
        vendor = str(payload.get("vendor") or "").strip().lower()
        if vendor == "opensearch":
            return [_product("opensearch", "OpenSearch", payload.get("server_version"))]
        if vendor == "elasticsearch":
            return [_product("elasticsearch", "Elasticsearch", payload.get("server_version"))]
        return []
    if module == "redis":
        # A protected RESP endpoint can be Redis or Valkey. The lifecycle
        # records an explicit null identity when INFO is unavailable; do not
        # turn that protocol-only confirmation into Redis-specific CVEs.
        implementation = str(payload.get("implementation") or "redis").strip().lower()
        if implementation == "valkey" or payload.get("valkey_version"):
            return [_product("valkey", "Valkey", payload.get("valkey_version") or payload.get("server_version"))]
        if payload.get("redis_version"):
            return [_product("redis", "Redis", payload.get("redis_version"))]
        if "implementation" in payload and not payload.get("implementation"):
            return []
        if implementation != "redis":
            return []
        return [_product("redis", "Redis", payload.get("redis_version") or payload.get("server_version"))]
    if module in {"zookeeper", "keeper"}:
        is_keeper = payload.get("is_keeper") is True or module == "keeper"
        return [
            _product(
                "clickhouse_keeper" if is_keeper else "apache_zookeeper",
                "ClickHouse Keeper" if is_keeper else "Apache ZooKeeper",
                payload.get("version"),
            )
        ]
    if module in {"registry", "harbor", "nexus", "docker-registry"}:
        if module == "docker-registry":
            return []
        products: list[DetectedProduct] = []
        if payload.get("is_harbor") is True and module in {"registry", "harbor"}:
            harbor_version = _nested_version(payload, "harbor_info", "harbor_version", "version")
            if harbor_version:
                release = re.fullmatch(r"(v?\d+\.\d+\.\d+)-[0-9a-f]{8}", harbor_version, re.IGNORECASE)
                if release:
                    harbor_version = release.group(1)
            products.append(_product("harbor", "Harbor", harbor_version))
        if payload.get("is_nexus") is True and module in {"registry", "nexus"}:
            products.append(
                _product(
                    "nexus_repository", "Nexus Repository", _nested_version(payload, "nexus_info", "version", "release")
                )
            )
        if payload.get("is_gitlab") is True and module == "registry":
            products.append(_product("gitlab", "GitLab", _nested_version(payload, "gitlab_info", "version")))
        return products
    return []


def _catalog_components(
    module: str, payload: Mapping[str, Any], catalog: CveCatalog, products: list[DetectedProduct]
) -> list[DetectedProduct]:
    from .cve_components import component_inventory

    inventory = component_inventory(module, payload)
    parents = {p.product_key for p in products if p.confidence in {"confirmed", "high"}}
    observations: list[DetectedProduct] = []
    seen: set[tuple[Any, ...]] = set()
    replaced: set[str] = set()
    for entry in catalog.entries:
        identity = entry.get("component")
        if not isinstance(identity, Mapping) or identity.get("parent_product") not in parents:
            continue
        for row in inventory["components"]:
            if any(row.get(field) != identity.get(field) for field in ("id", "kind", "parent_product")):
                continue
            key = str(entry["product"])
            replaced.add(key)
            if module == "jenkins" and row["enabled"] is False and not row.get("conflict"):
                continue
            version = None if row.get("conflict") else row["version"]
            marker = (key, version, row["scope"])
            if marker in seen:
                continue
            seen.add(marker)
            observations.append(
                DetectedProduct(
                    key,
                    row["id"],
                    version,
                    component_id=row["id"],
                    component_kind=row["kind"],
                    parent_product=row["parent_product"],
                    scope=row["scope"],
                )
            )
    return [p for p in products if p.product_key not in replaced] + observations


def _range_text(affected: Mapping[str, Any]) -> str:
    parts: list[str] = []
    if affected.get("introduced") is not None:
        parts.append(f">={affected['introduced']}")
    if affected.get("fixed") is not None:
        parts.append(f"<{affected['fixed']}")
    if affected.get("last_affected") is not None:
        parts.append(f"<={affected['last_affected']}")
    return ",".join(parts)


def _additional_evidence(module: str, payload: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Normalize module-specific checks that intentionally fall outside the catalog policy."""
    if module != "qdrant":
        return []
    assessment = payload.get("ghsa_f632_vm87_2m2f")
    if not isinstance(assessment, Mapping):
        return []
    return [
        {
            "id": str(assessment.get("cve") or "CVE-2026-25628"),
            "advisory_id": str(assessment.get("id") or "GHSA-f632-vm87-2m2f"),
            "title": "Arbitrary file write via /logger endpoint",
            "endpoint": str(assessment.get("endpoint") or "/logger"),
            "detected_version": _clean_version(assessment.get("version")),
            "affected_range": str(assessment.get("affected_range") or ">=1.9.3,<1.15.6"),
            "version_affected": assessment.get("version_affected"),
            "endpoint_reachable": assessment.get("logger_reachable"),
            "endpoint_blocked": assessment.get("logger_blocked"),
            "assessment": str(assessment.get("assessment") or "unknown"),
            "catalog_eligible": True,
            "catalog_access_condition": "requires_low_privileges",
        }
    ]


def _recent_unknown_version_entry(entry: Mapping[str, Any], *, today: date, cutoff: date) -> str | None:
    """Return the evidence for recency, excluding an undated boundary year.

    Most catalog entries lack a publication date. A CVE identifier is not a
    publication timestamp, so its year is usable only when that *whole* year
    falls inside the rolling four-year window.
    """

    published_at = entry.get("published_at")
    if isinstance(published_at, str):
        return "published_at" if cutoff <= date.fromisoformat(published_at) <= today else None
    cve_year = int(str(entry["id"]).split("-", maxsplit=2)[1])
    return "cve_id_year" if cutoff.year < cve_year <= today.year else None


def enumerate_record(
    module: str,
    payload: Mapping[str, Any],
    *,
    catalog: CveCatalog,
    confirmed: bool,
    resolver: ProductResolver | None = None,
    credentials_provided: bool = False,
    as_of: date | None = None,
) -> dict[str, Any]:
    evidence = _additional_evidence(module, payload)
    from .cve_components import component_inventory

    unavailable_details: dict[str, Any] = {
        "component_inventory": component_inventory(module, payload)
        if confirmed
        else {"status": "not_requested", "complete": False, "reason": "service_not_confirmed", "components": []},
        "assessments": [],
    }
    if not confirmed:
        return {
            "status": "unsupported",
            "reason": "service_not_confirmed",
            **unavailable_details,
            "catalog_version": catalog.version,
            "products": [],
            "findings": [],
            "additional_evidence": evidence,
        }
    if module == "kafka":
        return {
            "status": "unsupported",
            "reason": "unsupported_version_detection",
            **unavailable_details,
            "catalog_version": catalog.version,
            "products": [],
            "findings": [],
            "additional_evidence": evidence,
        }
    if module == "grpc":
        return {
            "status": "unsupported",
            "reason": "unsupported_product_detection",
            **unavailable_details,
            "catalog_version": catalog.version,
            "products": [],
            "findings": [],
            "additional_evidence": evidence,
        }
    products = (resolver or (lambda value: resolve_products(module, value)))(payload)
    products = _catalog_components(module, payload, catalog, products)
    if not products:
        return {
            "status": "unsupported",
            "reason": "unsupported_product_detection",
            **unavailable_details,
            "catalog_version": catalog.version,
            "products": [],
            "findings": [],
            "additional_evidence": evidence,
        }
    findings: list[dict[str, Any]] = []
    has_unknown_version = False
    has_known_match = False
    low_privilege_basis = (
        "anonymous_access"
        if payload.get("auth_required") is False
        else "provided_credentials"
        if credentials_provided
        else None
    )
    today = as_of or datetime.now(timezone.utc).date()
    cutoff_year = today.year - 4
    cutoff = date(cutoff_year, today.month, min(today.day, monthrange(cutoff_year, today.month)[1]))
    for product in products:
        if product.confidence not in {"confirmed", "high", "inferred"}:
            continue
        if product.confidence == "inferred" and product.version is not None:
            continue
        if not product.version or normalize_version(product.version, _version_scheme(product.product_key)) is None:
            has_unknown_version = True
            for entry in catalog.entries:
                if entry["product"] != product.product_key:
                    continue
                if entry.get("advisory_scope"):
                    # A published review of one upstream tag is not a range
                    # covering unknown releases or commercial Controller RPMs.
                    continue
                recency_basis = _recent_unknown_version_entry(entry, today=today, cutoff=cutoff)
                if recency_basis is None:
                    continue
                privileges_required = str(entry.get("privileges_required") or "N")
                # A speculative match must not imply that elevated product
                # permissions are available on an otherwise unverified target.
                if privileges_required == "H":
                    continue
                version_only_exception = entry.get("version_only_exception") is True and entry["id"] == "CVE-2025-11539"
                if privileges_required == "L" and low_privilege_basis is None and not version_only_exception:
                    continue
                findings.append(
                    {
                        "id": entry["id"],
                        "title": entry["title"],
                        "product": product.product_key,
                        **product.component_fields(),
                        "detected_version": None,
                        "version_assessment": "unknown",
                        **({"product_presence": "unverified"} if product.confidence == "inferred" else {}),
                        "published_at": entry.get("published_at"),
                        "recency_basis": recency_basis,
                        "severity": entry["severity"],
                        "score": entry["score"],
                        "vector": entry["vector"],
                        "privileges_required": privileges_required,
                        "access_basis": (
                            "network"
                            if privileges_required == "N"
                            else "renderer_token_required"
                            if version_only_exception and low_privilege_basis is None
                            else low_privilege_basis
                        ),
                        "impact": entry["impact"],
                        "affected_range": "; ".join(_range_text(item) for item in entry["affected"]),
                        "fixed_version": None,
                        "references": list(entry["references"]),
                    }
                )
            continue
        for entry in catalog.entries:
            if entry["product"] != product.product_key:
                continue
            for affected in entry["affected"]:
                matched = version_in_range(product.version, affected)
                if matched is True:
                    privileges_required = str(entry.get("privileges_required") or "N")
                    version_only_exception = (
                        entry.get("version_only_exception") is True and entry["id"] == "CVE-2025-11539"
                    )
                    local_advisory = entry.get("advisory_scope") in {"local_component", "installer"}
                    if (
                        privileges_required == "L"
                        and low_privilege_basis is None
                        and not version_only_exception
                        and not local_advisory
                    ):
                        break
                    has_known_match = True
                    findings.append(
                        {
                            "id": entry["id"],
                            "title": entry["title"],
                            "product": product.product_key,
                            **product.component_fields(),
                            "detected_version": product.version,
                            "severity": entry["severity"],
                            "score": entry["score"],
                            "vector": entry["vector"],
                            "privileges_required": privileges_required,
                            "access_basis": (
                                "local_access_required"
                                if local_advisory
                                else "network"
                                if privileges_required == "N"
                                else "privileged_account_required"
                                if privileges_required == "H"
                                else "renderer_token_required"
                                if version_only_exception and low_privilege_basis is None
                                else low_privilege_basis
                            ),
                            "impact": entry["impact"],
                            "affected_range": _range_text(affected),
                            "fixed_version": affected.get("fixed"),
                            "references": list(entry["references"]),
                            **({"advisory_scope": entry["advisory_scope"]} if entry.get("advisory_scope") else {}),
                            **({"score_scope": entry["score_scope"]} if entry.get("score_scope") else {}),
                        }
                    )
                    break
    findings.sort(key=_finding_recency_key)
    status = "matched" if has_known_match else "version_unknown" if has_unknown_version else "no_matches"
    from .cve_checks import assess_record

    assessments = assess_record(
        module,
        payload,
        entries=catalog.entries,
        products=[product.to_dict() for product in products],
        findings=findings,
        credentials_provided=credentials_provided,
    )
    findings.sort(key=_finding_recency_key)
    if has_known_match:
        status = "matched" if any(f.get("version_status") == "affected_range" for f in findings) else "no_matches"
    elif has_unknown_version:
        status = "version_unknown"
    else:
        status = "no_matches"
    return {
        "status": status,
        "catalog_version": catalog.version,
        "products": [product.to_dict() for product in products],
        "findings": findings,
        "additional_evidence": evidence,
        **assessments,
    }


def _finding_recency_key(item: Mapping[str, Any]) -> tuple[int, int, str]:
    """Sort catalog findings from the newest CVE identifier to the oldest."""
    cve_id = str(item.get("id") or "")
    match = _CVE_RE.fullmatch(cve_id)
    if match is None:
        return (0, 0, cve_id)
    _prefix, year, sequence = cve_id.split("-", maxsplit=2)
    return (-int(year), -int(sequence), str(item.get("product") or ""))


_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def _cve_finding_sort_key(finding: Mapping[str, Any]) -> tuple[int, int, float]:
    """Order CVE findings for display: known matches first, then version-unknown
    (speculative) ones; within each group by severity (CRITICAL→HIGH→…) and score↓.
    Only the output order changes — the finding set is untouched."""
    unknown = 1 if finding.get("version_assessment") == "unknown" else 0
    severity_rank = _SEVERITY_ORDER.get(str(finding.get("severity") or "").upper(), 4)
    try:
        score = float(finding.get("score") or 0)
    except (TypeError, ValueError):
        score = 0.0
    return (unknown, severity_rank, -score)


def render_finding_lines(payload: Mapping[str, Any], *, label: str, host: str, port: int) -> list[str]:
    enumeration = payload.get("cve_enumeration")
    if not isinstance(enumeration, Mapping):
        return []
    findings = enumeration.get("findings")
    if not isinstance(findings, list) or not any(isinstance(finding, Mapping) for finding in findings):
        return []
    # Use the same tab-separated prefix as module renderers. Fixed-width fields
    # combined with tabs shifted CVE rows farther right than their service row.
    prefix = f"{label}\t{host}\t{int(port)}\t "
    lines: list[str] = [f"{prefix}[*] CVE's Enumeration"]
    ordered = sorted((item for item in findings if isinstance(item, Mapping)), key=_cve_finding_sort_key)
    for finding in ordered:
        if finding.get("assessment") == "confirmed":
            lines.append(
                f"{prefix}[!] {finding.get('id')} confirmed "
                f"({finding.get('severity')} {float(finding.get('score') or 0):g}) {finding.get('title')}"
            )
        elif finding.get("assessment") == "not_vulnerable":
            lines.append(f"{prefix}[*] {finding.get('id')} check negative (scope:reported check)")
        elif finding.get("version_assessment") == "unknown":
            lines.append(
                f"{prefix}[!] Possibly {finding.get('id')} may affect this service "
                f"({finding.get('severity')} {float(finding.get('score') or 0):g}) {finding.get('title')}"
            )
        else:
            lines.append(
                f"{prefix}[!] {finding.get('id')} potentially affected "
                f"({finding.get('severity')} {float(finding.get('score') or 0):g}) {finding.get('title')}"
            )
    return lines


__all__ = [
    "CveCatalog",
    "CveCatalogError",
    "DetectedProduct",
    "ProductResolver",
    "enumerate_record",
    "load_catalog",
    "normalize_version",
    "render_finding_lines",
    "resolve_products",
    "version_in_range",
]
