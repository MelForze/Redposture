"""Documented read-only VMware endpoint contracts beyond the core four backends.

This module validates response bodies; it performs no I/O and authenticates nobody.
API versions, component versions and appliance versions remain distinct. An adapter
is a contract for a caller to execute, not a claim that its live transport exists.
"""

from __future__ import annotations

import ipaddress
import json
import re
import xml.etree.ElementTree as ET
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any
from urllib.parse import urlsplit

from .clients.http_api import HttpResponse
from .vmware_inventory import _PRODUCTS as INVENTORY_PRODUCTS

_DOC = "https://developer.broadcom.com/xapis/"
_VERSION = re.compile(r"[0-9]+(?:\.[0-9]+){1,7}(?:[-+][A-Za-z0-9.-]+)?\Z")
_VCD_NAMESPACE = "http://www.vmware.com/vcloud/versions"
_AVI_NAMES = frozenset(
    {
        "avi",
        "avi vantage",
        "avi load balancer",
        "vmware avi load balancer",
        "nsx advanced load balancer",
        "vmware nsx advanced load balancer",
    }
)
_RECOVERY_NAMES = frozenset(
    {"site recovery manager", "vmware site recovery manager", "vmware live site recovery", "live site recovery"}
)
_REPLICATION_NAMES = frozenset({"vsphere replication", "vmware vsphere replication"})


@dataclass(frozen=True)
class PageContract:
    kind: str
    items_field: str | None = None
    total_field: str | None = None
    page_param: str | None = None
    size_param: str | None = None
    cursor_field: str | None = None
    page_count_field: str | None = None
    default_size: int = 100
    response_kind: str | None = None


@dataclass(frozen=True)
class ReadOnlySource:
    path: str
    paging: PageContract
    docs: str
    auth_required: bool = True
    detail_path: str | None = None
    method: str = "GET"

    def __post_init__(self) -> None:
        if self.method != "GET" or not self.path.startswith("/") or self.path.startswith("//"):
            raise ValueError("VMware sources must be relative read-only GET endpoints")
        if urlsplit(self.path).scheme or urlsplit(self.path).netloc:
            raise ValueError("VMware sources cannot choose another origin")


@dataclass(frozen=True)
class EndpointAdapter:
    name: str
    product: str
    identity_paths: tuple[str, ...]
    auth_scheme: str
    sources: tuple[ReadOnlySource, ...]
    docs: tuple[str, ...]
    limitations: tuple[str, ...] = ()
    required_headers: tuple[str, ...] = ()
    identity_requires_auth: bool = False


@dataclass(frozen=True)
class EndpointIdentity:
    product: str
    version: str | None
    build: str | None
    evidence_paths: tuple[str, ...]
    api_versions: tuple[str, ...] = ()
    version_kind: str = "product"
    limitations: tuple[str, ...] = ()
    product_build: str | None = None

    def to_inventory(self, asset: str) -> dict[str, str | None]:
        if self.version_kind == "appliance":
            return {
                "asset": asset,
                "product": self.product,
                "version": None,
                "build": self.product_build,
                "version_kind": "appliance",
                "appliance_version": self.version,
                "appliance_build": self.build,
            }
        return {"asset": asset, "product": self.product, "version": self.version, "build": self.build}


@dataclass(frozen=True)
class SourcePage:
    items: Sequence[Mapping[str, Any]]
    next_query: Mapping[str, str | int] | None
    total: int | None
    complete: bool
    snapshot: str | None = None


_AVI_DOC = _DOC + "vmware-avi-load-balancer/latest/"
_VCD_DOC = _DOC + "vmware-cloud-director-api/latest/doc/operations/GET-SupportedVersions.html"
_HCX_DOC = _DOC + "hcx-workload-migration-apis/latest/hybridity/api/interconnect/serviceMesh/get/"
_NETWORK_DOC = _DOC + "vcf-operations-for-networks-api/latest/"
_RECOVERY_DOC = _DOC + "vmware-live-site-recovery-configuration-api/latest/appliance/get/"
_AVI_PAGING = PageContract("numbered", "results", "count", "page", "page_size", default_size=200)
_VCD_PAGING = PageContract(
    "numbered", "values", "resultTotal", "page", "pageSize", page_count_field="pageCount", default_size=128
)
_NETWORK_PAGING = PageContract(
    "cursor", "results", "total_count", size_param="size", cursor_field="cursor", default_size=100
)
_SINGLE = PageContract("single")
_ANTREA_DOC = "https://github.com/antrea-io/antrea/blob/v2.7.0/docs/api.md"
_ANTREA_RESOURCES = (
    ("system.antrea.io/v1beta1/controllerinfos", "AntreaControllerInfoList"),
    ("controlplane.antrea.io/v1beta2/networkpolicies", "NetworkPolicyList"),
    ("controlplane.antrea.io/v1beta2/addressgroups", "AddressGroupList"),
    ("controlplane.antrea.io/v1beta2/appliedtogroups", "AppliedToGroupList"),
    ("controlplane.antrea.io/v1beta2/egressgroups", "EgressGroupList"),
    ("crd.antrea.io/v1beta1/networkpolicies", "NetworkPolicyList"),
    ("crd.antrea.io/v1beta1/clusternetworkpolicies", "ClusterNetworkPolicyList"),
    ("crd.antrea.io/v1beta1/tiers", "TierList"),
    ("crd.antrea.io/v1beta1/egresses", "EgressList"),
)

ADAPTERS: Mapping[str, EndpointAdapter] = MappingProxyType(
    {
        "avi": EndpointAdapter(
            "avi",
            "vmware.avi_load_balancer",
            ("/api/initial-data",),
            "basic_or_session_cookie",
            (
                ReadOnlySource(
                    "/api/virtualservice",
                    _AVI_PAGING,
                    _AVI_DOC + "api/virtualservice/get/",
                    detail_path="/api/virtualservice/{uuid}",
                ),
                ReadOnlySource("/api/pool", _AVI_PAGING, _AVI_DOC),
                ReadOnlySource("/api/tenant", _AVI_PAGING, _AVI_DOC),
            ),
            (_AVI_DOC + "api/initial-data/get/", _AVI_DOC),
            ("tenant_scope_only", "caller_must_supply_compatible_avi_api_version"),
            ("X-Avi-Version",),
        ),
        "cloud-director": EndpointAdapter(
            "cloud-director",
            "vmware.cloud_director",
            ("/api/versions",),
            "vcloud_authorization_or_bearer_session",
            (
                ReadOnlySource(
                    "/cloudapi/1.0.0/orgs",
                    _VCD_PAGING,
                    _DOC + "vmware-cloud-director-openapi/latest/cloudapi/1.0.0/orgs/get/",
                ),
            ),
            (_VCD_DOC,),
            ("supported_api_versions_are_not_product_versions", "visible_organizations_only"),
            ("Accept",),
        ),
        "hcx": EndpointAdapter(
            "hcx",
            "vmware.hcx",
            ("/hybridity/api/interconnect/serviceMesh",),
            "x-hm-authorization_or_vcf_sso_token",
            (
                ReadOnlySource(
                    "/hybridity/api/interconnect/serviceMesh",
                    PageContract("list", "items"),
                    _HCX_DOC,
                    detail_path="/hybridity/api/interconnect/serviceMesh/{serviceMeshId}",
                ),
            ),
            (_HCX_DOC,),
            ("empty_inventory_cannot_confirm_product", "product_version_not_in_service_mesh_response"),
            identity_requires_auth=True,
        ),
        "vcf-operations-networks": EndpointAdapter(
            "vcf-operations-networks",
            "vmware.vcf_operations_for_networks",
            ("/api/ni/info/version", "/api/ni/infra/expanded-nodes"),
            "network_insight_token_or_ops_token",
            (
                ReadOnlySource(
                    "/api/ni/infra/expanded-nodes",
                    PageContract("list", "results", "total_count"),
                    _NETWORK_DOC + "api/ni/infra/expanded-nodes/get/",
                ),
                ReadOnlySource(
                    "/api/ni/entities/vms",
                    _NETWORK_PAGING,
                    _NETWORK_DOC + "api/ni/entities/vms/get/",
                    detail_path="/api/ni/entities/vms/{entity_id}",
                ),
            ),
            (_NETWORK_DOC + "api/ni/info/version/get/", _NETWORK_DOC + "api/ni/infra/expanded-nodes/get/"),
            ("infrastructure_identity_requires_administrator", "api_version_alone_does_not_confirm_product"),
            identity_requires_auth=True,
        ),
        "live-site-recovery": EndpointAdapter(
            "live-site-recovery",
            "vmware.live_recovery",
            ("/appliance",),
            "x-dr-session",
            (ReadOnlySource("/appliance", _SINGLE, _RECOVERY_DOC),),
            (_RECOVERY_DOC,),
            ("appliance_version_is_separate_from_product_build", "recovery_plans_not_collected"),
            identity_requires_auth=True,
        ),
        "vsphere-replication": EndpointAdapter(
            "vsphere-replication",
            "vmware.vsphere_replication",
            ("/appliance",),
            "x-dr-session",
            (ReadOnlySource("/appliance", _SINGLE, _RECOVERY_DOC),),
            (_RECOVERY_DOC,),
            ("appliance_version_is_separate_from_product_build", "replications_not_collected"),
            identity_requires_auth=True,
        ),
        "gemfire": EndpointAdapter(
            "gemfire",
            "vmware.tanzu_gemfire",
            ("/gemfire/v1/version/full",),
            "basic",
            (
                ReadOnlySource(
                    "/management/v1/regions",
                    PageContract("gemfire", "result"),
                    "https://gemfire.dev/quickstart/docker/",
                ),
                ReadOnlySource(
                    "/gemfire-api/v1",
                    PageContract("list", "regions"),
                    "https://gemfire.dev/quickstart/docker/",
                    detail_path="/gemfire-api/v1/{name}?limit=ALL",
                ),
            ),
            ("https://gemfire.dev/quickstart/docker/",),
            (
                "management_and_data_apis_may_require_separate_explicit_endpoints",
                "data_only_api_does_not_prove_product_identity",
            ),
        ),
        "antrea": EndpointAdapter(
            "antrea",
            "vmware.antrea",
            ("/apis/system.antrea.io/v1beta1/controllerinfos",),
            "bearer",
            tuple(
                ReadOnlySource(
                    "/apis/" + path,
                    PageContract(
                        "kubernetes", "items", size_param="limit", cursor_field="continue", response_kind=kind
                    ),
                    _ANTREA_DOC,
                )
                for path, kind in _ANTREA_RESOURCES
            ),
            (_ANTREA_DOC,),
            (
                "antrea_runtime_evidence_does_not_identify_a_commercial_vmware_distribution",
                "crd_sources_require_kubernetes_api_or_an_explicit_gateway",
            ),
            identity_requires_auth=True,
        ),
    }
)


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) and value.strip() and value.isprintable() else None


def _version(value: Any) -> str | None:
    return value if isinstance(value, str) and _VERSION.fullmatch(value) else None


def _integer(value: Any) -> int | None:
    return value if type(value) is int and value >= 0 else None


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON fields")
        result[key] = value
    return result


def _payload(value: Any) -> Any:
    if isinstance(value, HttpResponse):
        if value.status != 200 or value.error or value.truncated:
            return None
        value = value.body
    if isinstance(value, bytes):
        try:
            value = value.decode("utf-8-sig")
        except UnicodeDecodeError:
            return None
    if isinstance(value, str) and value.lstrip().startswith(("{", "[")):
        try:
            return json.loads(value, object_pairs_hook=_unique_object)
        except (ValueError, RecursionError):
            return None
    return value


def _cloud_director(value: Any) -> tuple[str, ...] | None:
    if not isinstance(value, str) or "\x00" in value or "<!DOCTYPE" in value.upper() or "<!ENTITY" in value.upper():
        return None
    try:
        root = ET.fromstring(value)
    except ET.ParseError:
        return None
    if root.tag != f"{{{_VCD_NAMESPACE}}}SupportedVersions":
        return None
    infos = root.findall(f"{{{_VCD_NAMESPACE}}}VersionInfo")
    if not infos:
        return None
    versions = []
    for info in infos:
        version = _version(info.findtext(f"{{{_VCD_NAMESPACE}}}Version"))
        login_url = info.findtext(f"{{{_VCD_NAMESPACE}}}LoginUrl") or ""
        try:
            parsed = urlsplit(login_url)
        except ValueError:
            return None
        if (
            not version
            or parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or not parsed.path.endswith("/api/sessions")
            or parsed.username
            or parsed.password
        ):
            return None
        versions.append(version)
    return tuple(dict.fromkeys(versions))


def detect_endpoint(product: str, responses: Mapping[str, Any]) -> EndpointIdentity | None:
    """Validate exact endpoint bodies, without trusting HTTP 200 or a generic version.

    Raw mappings are already-decoded successful bodies supplied by a caller.
    HttpResponse inputs additionally require complete, successful HTTP responses.
    The function never follows response URLs, creates sessions or claims auth.
    """
    adapter = ADAPTERS.get(product) or next((item for item in ADAPTERS.values() if item.product == product), None)
    if adapter is None:
        return None
    values = {path: _payload(responses.get(path)) for path in adapter.identity_paths}
    if any(value is None for value in values.values()):
        return None
    version = None
    build = None
    api_versions: tuple[str, ...] = ()
    version_kind = "product"
    product_build = None
    limitations = adapter.limitations
    value = values[adapter.identity_paths[0]]
    if adapter.name == "cloud-director":
        api_versions = _cloud_director(value) or ()
        if not api_versions:
            return None
        version_kind = "unknown"
    elif adapter.name == "gemfire":
        if not isinstance(value, str) or "\x00" in value:
            return None
        fields: dict[str, str] = {}
        for line in value.splitlines():
            key, separator, item = line.partition(":")
            key, item = key.strip(), item.strip()
            if not separator or not key or key in fields:
                return None
            fields[key] = item
        if (
            fields.get("Product-Name") not in {"Tanzu GemFire", "VMware GemFire", "GemFire"}
            or not re.fullmatch(r"[0-9a-fA-F]{40,64}", fields.get("GemFire-Source-Revision", ""))
            or not _text(fields.get("GemFire-Source-Repository"))
            or not _text(fields.get("Build-Id"))
        ):
            return None
        version = _version(fields.get("GemFire-Version"))
        if version is None:
            return None
        build = fields["Build-Id"]
    elif not isinstance(value, Mapping):
        return None
    elif adapter.name == "antrea":
        items = value.get("items")
        metadata = value.get("metadata")
        if (
            value.get("kind") != "AntreaControllerInfoList"
            or value.get("apiVersion") != "system.antrea.io/v1beta1"
            or not isinstance(metadata, Mapping)
            or metadata.get("continue") not in (None, "")
            or not isinstance(items, Sequence)
            or isinstance(items, (str, bytes))
            or len(items) != 1
        ):
            return None
        item = items[0]
        if not isinstance(item, Mapping):
            return None
        pod, node, name = item.get("podRef"), item.get("nodeRef"), item.get("metadata")
        if (
            not isinstance(name, Mapping)
            or name.get("name") != "antrea-controller"
            or not isinstance(pod, Mapping)
            or pod.get("kind") != "Pod"
            or not _text(pod.get("name"))
            or not _text(pod.get("namespace"))
            or not isinstance(node, Mapping)
            or node.get("kind") != "Node"
            or not _text(node.get("name"))
            or _integer(item.get("connectedAgentNum")) is None
            or type(item.get("apiPort")) is not int
            or not 0 < item["apiPort"] <= 65535
            or not isinstance(item.get("networkPolicyControllerInfo"), Mapping)
        ):
            return None
        reported_version = item.get("version")
        version = _version(reported_version.removeprefix("v")) if isinstance(reported_version, str) else None
        if version is None:
            return None
        conditions = item.get("controllerConditions")
        if not isinstance(conditions, Sequence) or isinstance(conditions, (str, bytes)) or not conditions:
            return None
        if any(
            not isinstance(c, Mapping)
            or c.get("type") != "ControllerHealthy"
            or not isinstance(c.get("status"), str)
            or c.get("status") not in {"True", "False", "Unknown"}
            for c in conditions
        ):
            return None
    elif adapter.name == "avi":
        details = value.get("version")
        if (
            not isinstance(details, Mapping)
            or not _text(details.get("product"))
            or not _text(details.get("product_name"))
        ):
            return None
        if details["product_name"].strip().casefold() not in _AVI_NAMES or not _version(details.get("min_version")):
            return None
        if not _text(details.get("date")) or not _text(details.get("tag")):
            return None
        if (
            type(value.get("user_initial_setup")) is not bool
            or type(value.get("welcome_workflow_complete")) is not bool
        ):
            return None
        version = _version(details.get("version"))
        build_number = _integer(details.get("build"))
        if version is None or build_number is None:
            return None
        build = str(build_number)
    elif adapter.name == "hcx":
        items = value.get("items")
        if not isinstance(items, list) or not items:
            return None
        for item in items:
            if (
                not isinstance(item, Mapping)
                or not _text(item.get("serviceMeshId"))
                or type(item.get("isLocalMesh")) is not bool
            ):
                return None
            profiles = item.get("computeProfiles")
            if (
                not _text(item.get("name"))
                or not isinstance(profiles, list)
                or not profiles
                or not isinstance(item.get("services"), list)
            ):
                return None
            if any(
                not isinstance(profile, Mapping)
                or not _text(profile.get("computeProfileId"))
                or not _text(profile.get("endpointId"))
                for profile in profiles
            ):
                return None
        version_kind = "unknown"
    elif adapter.name == "vcf-operations-networks":
        api_version = _version(value.get("api_version"))
        nodes = values["/api/ni/infra/expanded-nodes"]
        if (
            not api_version
            or not isinstance(nodes, Mapping)
            or not isinstance(nodes.get("results"), list)
            or not nodes["results"]
        ):
            return None
        platform_versions = set()
        for node in nodes["results"]:
            if (
                not isinstance(node, Mapping)
                or node.get("entity_type") != "NODE"
                or node.get("node_type") not in {"PROXY_VM", "PLATFORM_VM"}
            ):
                return None
            if not _text(node.get("node_id")) or not _text(node.get("id")) or not _version(node.get("version")):
                return None
            try:
                address = node.get("ip_address")
                if not isinstance(address, str):
                    return None
                ipaddress.ip_address(address)
            except (ValueError, TypeError):
                return None
            if node["node_type"] == "PLATFORM_VM":
                platform_versions.add(node["version"])
        api_versions = (api_version,)
        version = _version(value.get("version_string"))
        if version is None and len(platform_versions) == 1:
            version = platform_versions.pop()
        if version is None:
            limitations += ("platform_product_version_unavailable_or_inconsistent",)
            version_kind = "unknown"
    else:
        expected_names = _RECOVERY_NAMES if adapter.name == "live-site-recovery" else _REPLICATION_NAMES
        product_name = _text(value.get("product_name"))
        version = _version(value.get("appliance_version"))
        if not product_name or product_name.strip().casefold() not in expected_names or not version:
            return None
        if (
            not _text(value.get("hostname"))
            or not _text(value.get("appliance_build_number"))
            or not value["appliance_build_number"].isdigit()
        ):
            return None
        build = value["appliance_build_number"]
        raw_product_build = _text(value.get("product_build_number"))
        if raw_product_build and raw_product_build.isdigit():
            product_build = raw_product_build
        version_kind = "appliance"
    return EndpointIdentity(
        adapter.product, version, build, adapter.identity_paths, api_versions, version_kind, limitations, product_build
    )


def parse_page(source: ReadOnlySource, payload: Any, *, query: Mapping[str, str | int] | None = None) -> SourcePage:
    """Parse a documented list response and return query parameters for its next page.

    URLs returned in object references are deliberately not pagination controls.
    Repeated cursors, inconsistent totals and error bodies fail visibly.
    """
    value = _payload(payload)
    if not isinstance(value, Mapping):
        raise ValueError("expected complete VMware object response")
    paging = source.paging
    if paging.kind == "single":
        return SourcePage((value,), None, 1, True)
    if paging.kind == "gemfire":
        if (
            value.get("statusCode") != "OK"
            or not isinstance(value.get("result"), Sequence)
            or isinstance(value["result"], (str, bytes))
        ):
            raise ValueError("GemFire management request did not succeed")
        items = value["result"]
        if any(not isinstance(item, Mapping) for item in items):
            raise ValueError("invalid GemFire management inventory")
        return SourcePage(items, None, len(items), True)
    items = value.get(paging.items_field)
    if not isinstance(items, list) or any(not isinstance(item, Mapping) for item in items):
        raise ValueError("expected VMware inventory item array")
    total = _integer(value.get(paging.total_field)) if paging.total_field else None
    if paging.total_field and paging.total_field in value and total is None:
        raise ValueError("invalid VMware inventory total")
    if total is not None and total < len(items):
        raise ValueError("VMware inventory total is smaller than returned page")
    active_query = dict(query or {})
    if paging.kind == "kubernetes":
        metadata = value.get("metadata")
        expected_version = "/".join(source.path.split("/")[2:4])
        if (
            value.get("apiVersion") != expected_version
            or value.get("kind") != paging.response_kind
            or not isinstance(metadata, Mapping)
        ):
            raise ValueError("invalid Antrea resource list")
        cursor = metadata.get("continue")
        if cursor not in (None, "") and (not _text(cursor) or cursor == active_query.get("continue")):
            raise ValueError("invalid or repeated Antrea continuation")
        remaining = metadata.get("remainingItemCount")
        if remaining is not None and (
            _integer(remaining) is None or (not cursor and remaining > 0) or (cursor and remaining == 0)
        ):
            raise ValueError("inconsistent Antrea remaining count")
        revision = metadata.get("resourceVersion")
        if revision is not None and not _text(revision):
            raise ValueError("invalid Antrea resource version")
        size = active_query.get("limit", paging.default_size)
        if isinstance(size, bool) or not str(size).isdigit() or int(size) < 1:
            raise ValueError("invalid Antrea page limit")
        next_query = {**active_query, "limit": int(size), "continue": cursor} if cursor else None
        return SourcePage(items, next_query, None, not bool(cursor), snapshot=revision)
    if paging.kind == "list":
        complete = total is None or total == len(items)
        return SourcePage(items, None, total, complete)
    if paging.kind == "cursor":
        if paging.cursor_field is None or paging.size_param is None:
            raise ValueError("cursor contract requires cursor and size fields")
        cursor = value.get(paging.cursor_field)
        if cursor not in (None, "") and not _text(cursor):
            raise ValueError("invalid VMware continuation cursor")
        if cursor and cursor == str(active_query.get(paging.cursor_field, "")):
            raise ValueError("repeated VMware continuation cursor")
        if not cursor and not active_query.get(paging.cursor_field) and total is not None and total > len(items):
            raise ValueError("missing VMware continuation cursor for advertised inventory")
        next_query = (
            {
                **active_query,
                paging.size_param: active_query.get(paging.size_param, paging.default_size),
                paging.cursor_field: cursor,
            }
            if cursor
            else None
        )
        return SourcePage(items, next_query, total, not bool(cursor))
    if paging.kind != "numbered":
        raise ValueError("unsupported VMware pagination contract")
    if paging.page_param is None or paging.size_param is None:
        raise ValueError("numbered contract requires page and size fields")
    try:
        page = int(active_query.get(paging.page_param, 1))
        size = int(active_query.get(paging.size_param, paging.default_size))
    except (ValueError, TypeError) as exc:
        raise ValueError("invalid VMware page query") from exc
    if page < 1 or size < 1:
        raise ValueError("VMware page and size must be positive")
    reported_size = value.get("pageSize" if paging.page_count_field else "page_size")
    if reported_size is not None:
        if type(reported_size) is not int or reported_size <= 0:
            raise ValueError("invalid VMware response page size")
        if page != 1 and reported_size != size:
            raise ValueError("VMware page size changed mid traversal")
        size = reported_size
    elif page == 1 and paging.size_param not in active_query and 0 < len(items) < size:
        # Discover the server's initial page size; carrying our assumed default
        # into page2 could skip rows when the server has a smaller default/cap.
        size = len(items)
    if len(items) > size:
        raise ValueError("VMware response exceeds declared page size")
    consumed = (page - 1) * size + len(items)
    if paging.page_count_field:
        pages = _integer(value.get(paging.page_count_field))
        response_page = _integer(value.get("page"))
        if pages is None or response_page != page or page > max(1, pages) or total is None:
            raise ValueError("inconsistent VMware response page")
        expected_pages = (total + size - 1) // size
        if pages not in {expected_pages, max(1, expected_pages)}:
            raise ValueError("inconsistent VMware page count and total")
        more = page < pages
    else:
        more = consumed < total if total is not None else len(items) == size
    if more and not items:
        raise ValueError("empty VMware page with pending inventory")
    if total is not None and (consumed > total or (not more and consumed != total) or (more and len(items) != size)):
        raise ValueError("inconsistent VMware page items and total")
    next_query = {**active_query, paging.page_param: page + 1, paging.size_param: size} if more else None
    return SourcePage(items, next_query, total, not more)


def coverage_matrix() -> tuple[dict[str, str], ...]:
    """Account for every offline product ID without implying a universal VMware API."""
    endpoint_products = {adapter.product: adapter.name for adapter in ADAPTERS.values()}
    existing = {
        "vmware.vcenter_server": "vsphere",
        "vmware.esxi": "vsphere",
        "vmware.esx": "vsphere",
        "vmware.esxio": "vsphere",
        "vmware.server": "vsphere",
        "vmware.nsx": "nsx",
        "vmware.sddc_manager": "sddc-manager",
        "vmware.vcf_operations": "vcf-operations",
    }
    suites = {
        "vmware.cloud_foundation",
        "vmware.cloud_foundation_edge",
        "vmware.vsphere",
        "vmware.vsphere_foundation",
        "vmware.vsan",
        "vmware.vdefend",
        "vmware.vdefend_distributed_firewall",
        "vmware.vdefend_gateway_firewall",
    }
    local = {"vmware.workstation", "vmware.fusion", "vmware.tools"}
    result = []
    for product in sorted(set(INVENTORY_PRODUCTS) | set(endpoint_products)):
        if product in endpoint_products:
            status, backend, reason = (
                "endpoint_contract",
                endpoint_products[product],
                "transport_integration_and_authenticated_access_required",
            )
        elif product in existing:
            status, backend, reason = "existing_backend", existing[product], "core_live_backend"
        elif product in suites:
            status, backend, reason = "component_inventory", "", "suite_or_component_identity_requires_own_evidence"
        elif product in local:
            status, backend, reason = "local_inventory", "", "desktop_or_guest_product_no_remote_adapter"
        else:
            status, backend, reason = "unsupported", "", "documented_identity_and_inventory_adapter_not_implemented"
        result.append({"product": product, "status": status, "backend": backend, "reason": reason})
    return tuple(result)
