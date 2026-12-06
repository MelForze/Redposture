"""Command registry for CLI parser construction and runtime dispatch."""

from __future__ import annotations

import argparse
import importlib
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .cli_modules.airflow import configure_airflow_parser
from .cli_modules.clickhouse import configure_clickhouse_parser
from .cli_modules.consul import configure_consul_parser
from .cli_modules.datastores import configure_etcd_parser, configure_kafka_parser, configure_redis_parser
from .cli_modules.docker_engine import configure_docker_parser
from .cli_modules.elastic import configure_elastic_parser
from .cli_modules.exporters import configure_collect_parser, configure_trigger_parser
from .cli_modules.gitlab import configure_gitlab_parser
from .cli_modules.grafana import configure_grafana_parser
from .cli_modules.grpc import configure_grpc_parser
from .cli_modules.inventory import PRODUCT_LABELS, configure_inventory_parser
from .cli_modules.jenkins import configure_jenkins_parser
from .cli_modules.jupyter import configure_jupyter_parser
from .cli_modules.keeper import configure_keeper_parser
from .cli_modules.keycloak import configure_keycloak_parser
from .cli_modules.kubeapi import configure_kubeapi_parser
from .cli_modules.minio import configure_minio_parser
from .cli_modules.mongodb import MongoDBHelpFormatter, configure_mongodb_parser
from .cli_modules.nomad import configure_nomad_parser
from .cli_modules.oci_registry import (
    configure_docker_registry_parser,
    configure_harbor_parser,
    configure_nexus_parser,
)
from .cli_modules.oracle import configure_oracle_parser
from .cli_modules.portainer import configure_portainer_parser
from .cli_modules.postgres import PostgresHelpFormatter, configure_postgres_parser
from .cli_modules.proxmox import configure_proxmox_parser
from .cli_modules.qdrant import configure_qdrant_parser
from .cli_modules.rabbitmq import configure_rabbitmq_parser
from .cli_modules.scan import configure_scan_parser
from .cli_modules.spark import configure_spark_parser
from .cli_modules.spray import configure_spray_parser
from .cli_modules.vault import configure_vault_parser
from .cli_modules.vmware_inventory import configure_vmware_inventory_parser
from .cli_modules.wazuh import configure_wazuh_parser
from .cli_modules.yarn import configure_yarn_parser
from .cli_modules.zookeeper import configure_zookeeper_parser

COMMAND_LISTEN = "listen"
COMMAND_TRIGGER = "trigger"
COMMAND_COLLECT = "collect"
COMMAND_REDIS = "redis"
COMMAND_DOCKER_REGISTRY = "docker-registry"
COMMAND_HARBOR = "harbor"
COMMAND_NEXUS = "nexus"
COMMAND_POSTGRES = "postgres"
COMMAND_CLICKHOUSE = "clickhouse"
COMMAND_ETCD = "etcd"
COMMAND_PROXMOX = "proxmox"
COMMAND_GRAFANA = "grafana"
COMMAND_KEYCLOAK = "keycloak"
COMMAND_JENKINS = "jenkins"
COMMAND_NOMAD = "nomad"
COMMAND_JUPYTER = "jupyter"
COMMAND_VAULT = "vault"
COMMAND_GITLAB = "gitlab"
COMMAND_CONSUL = "consul"
COMMAND_QDRANT = "qdrant"
COMMAND_KUBEAPI = "kubeapi"
COMMAND_MINIO = "minio"
COMMAND_RABBITMQ = "rabbitmq"
COMMAND_AIRFLOW = "airflow"
COMMAND_KAFKA = "kafka"
COMMAND_ZOOKEEPER = "zookeeper"
COMMAND_KEEPER = "keeper"
COMMAND_ELASTIC = "elastic"
COMMAND_GRPC = "grpc"
COMMAND_MONGODB = "mongodb"
COMMAND_DOCKER = "docker"
COMMAND_ORACLE = "oracle"
COMMAND_SELFCERT = "selfcert"
COMMAND_EXPORTERS = "exporters"
COMMAND_SPRAY = "spray"
COMMAND_PORTAINER = "portainer"
COMMAND_SPARK = "spark"
COMMAND_YARN = "yarn"
COMMAND_VMWARE = "vmware"
COMMAND_WAZUH = "wazuh"


@dataclass(frozen=True)
class ParserHelperSet:
    add_output_flags: Callable[..., None]
    add_log_flag: Callable[..., None]
    add_scan_host_flags: Callable[..., None]
    add_multi_ports_flag: Callable[..., None]
    add_save_flag: Callable[..., None]
    add_listener_flags: Callable[..., None]
    append_selected_defaults: Callable[..., None]
    mirror_group_actions: Callable[..., None]
    # `--port` now accepts either a single int (returned as int for backward
    # compatibility) or a list/range/file spec (returned as str and merged
    # with `args.ports` downstream). See `_port_spec` in cli_args.py.
    port_type: Callable[[str], int | str]
    scalar_port_type: Callable[[str], int]
    positive_int: Callable[[str], int]


@dataclass(frozen=True)
class CommandSpec:
    name: str
    help: str
    runner_attr: str
    configure_parser: Callable[[argparse.ArgumentParser, ParserHelperSet], None]
    description: str | None = None
    formatter_class: type[argparse.HelpFormatter] | None = argparse.ArgumentDefaultsHelpFormatter
    runner_module: str | None = None


@dataclass(frozen=True)
class ExportersActionSpec:
    name: str
    help: str
    runner_attr: str
    configure_parser: Callable[[argparse.ArgumentParser, ParserHelperSet], None]
    runner_module: str | None = None


RuntimeCommandSpec = CommandSpec | ExportersActionSpec


_STAGE_RUNNER_MODULES: dict[str, str] = {
    COMMAND_TRIGGER: "redposture_core.stage_trigger",
    COMMAND_COLLECT: "redposture_core.stage_collect",
    COMMAND_REDIS: "redposture_core.modules.redis.stage",
    COMMAND_DOCKER_REGISTRY: "redposture_core.modules.docker_registry.stage",
    COMMAND_HARBOR: "redposture_core.modules.harbor.stage",
    COMMAND_NEXUS: "redposture_core.modules.nexus.stage",
    COMMAND_POSTGRES: "redposture_core.modules.postgres.stage",
    COMMAND_CLICKHOUSE: "redposture_core.modules.clickhouse.stage",
    COMMAND_ETCD: "redposture_core.modules.etcd.stage",
    COMMAND_PROXMOX: "redposture_core.modules.proxmox.stage",
    COMMAND_GRAFANA: "redposture_core.modules.grafana.stage",
    COMMAND_KEYCLOAK: "redposture_core.modules.keycloak.stage",
    COMMAND_JENKINS: "redposture_core.modules.jenkins.stage",
    COMMAND_NOMAD: "redposture_core.modules.nomad.stage",
    COMMAND_PORTAINER: "redposture_core.modules.portainer.stage",
    COMMAND_SPARK: "redposture_core.modules.spark.stage",
    COMMAND_YARN: "redposture_core.modules.yarn.stage",
    COMMAND_JUPYTER: "redposture_core.modules.jupyter.stage",
    COMMAND_VAULT: "redposture_core.modules.vault.stage",
    COMMAND_GITLAB: "redposture_core.modules.gitlab.stage",
    COMMAND_CONSUL: "redposture_core.modules.consul.stage",
    COMMAND_QDRANT: "redposture_core.modules.qdrant.stage",
    COMMAND_KUBEAPI: "redposture_core.modules.kubeapi.stage",
    COMMAND_MINIO: "redposture_core.modules.minio.stage",
    COMMAND_RABBITMQ: "redposture_core.modules.rabbitmq.stage",
    COMMAND_AIRFLOW: "redposture_core.modules.airflow.stage",
    COMMAND_KAFKA: "redposture_core.modules.kafka.stage",
    COMMAND_ZOOKEEPER: "redposture_core.modules.zookeeper.stage",
    COMMAND_KEEPER: "redposture_core.modules.keeper.stage",
    COMMAND_ELASTIC: "redposture_core.modules.elastic.stage",
    COMMAND_GRPC: "redposture_core.modules.grpc.stage",
    COMMAND_MONGODB: "redposture_core.modules.mongodb.stage",
    COMMAND_DOCKER: "redposture_core.modules.docker.stage",
    COMMAND_ORACLE: "redposture_core.modules.oracle.stage",
    COMMAND_SELFCERT: "redposture_core.stage_selfcert",
}


# Canonical list of audit-module command names (those whose runner lives under
# `redposture_core.modules.<name>`). Single source of truth for tests and tools
# that need to enumerate the audit modules instead of hard-coding the list.
AUDIT_MODULE_NAMES: tuple[str, ...] = tuple(
    name for name, target in _STAGE_RUNNER_MODULES.items() if target.startswith("redposture_core.modules.")
)


def resolve_command_runner(spec: RuntimeCommandSpec) -> Callable[..., int]:
    """Resolve a registered command runner lazily.

    Lazy resolution keeps `cli.py` independent from stage-module imports. It
    also makes tests patch the registry boundary instead of relying on
    `cli.py` exporting every runner function as an accidental API.
    """

    module_name = spec.runner_module or _STAGE_RUNNER_MODULES.get(spec.name)
    if not module_name:
        raise LookupError(f"no runner module registered for command {spec.name!r}")
    try:
        module = importlib.import_module(module_name)
    except (ModuleNotFoundError, ImportError) as exc:
        raise LookupError(
            f"cannot import module {module_name!r} for command {spec.name!r}: {exc}; try reinstalling the package"
        ) from exc
    runner = getattr(module, spec.runner_attr, None)
    if not callable(runner):
        raise LookupError(f"runner {module_name}:{spec.runner_attr} is not callable")
    return runner


# Helper sets reused across modules. Names must match both the `ParserHelperSet`
# fields and the keyword parameters of the underlying `configure_*_parser`.
_HTTP_MODULE_HELPERS: tuple[str, ...] = (
    "add_output_flags",
    "add_log_flag",
    "add_scan_host_flags",
    "add_multi_ports_flag",
    "add_save_flag",
    "port_type",
)
_HTTP_MODULE_HELPERS_WITH_MIRROR: tuple[str, ...] = (*_HTTP_MODULE_HELPERS, "mirror_group_actions")
_DATASTORE_HELPERS: tuple[str, ...] = (
    "add_scan_host_flags",
    "add_multi_ports_flag",
    "add_save_flag",
    "add_log_flag",
    "add_output_flags",
    "append_selected_defaults",
    "port_type",
)
_DATASTORE_HELPERS_WITH_POSITIVE_INT: tuple[str, ...] = (*_DATASTORE_HELPERS, "positive_int")


def _make_configurator(
    configure_fn: Callable[..., None],
    helper_names: tuple[str, ...],
) -> Callable[[argparse.ArgumentParser, ParserHelperSet], None]:
    """Build a parser configurator that forwards the named helpers as keyword
    arguments. This replaces a wall of near-identical wrapper functions with a
    single data-driven dispatch; `helper_names` is the per-command contract of
    which `ParserHelperSet` fields the module's `configure_*_parser` expects."""

    def _configure(parser: argparse.ArgumentParser, helpers: ParserHelperSet) -> None:
        configure_fn(parser, **{name: getattr(helpers, name) for name in helper_names})

    return _configure


EXPORTERS_ACTION_SPECS: tuple[ExportersActionSpec, ...] = (
    ExportersActionSpec(
        name=COMMAND_COLLECT,
        help="Collect debug/runtime endpoints from a target service list.",
        runner_attr="run_collect_stage",
        configure_parser=_make_configurator(
            configure_collect_parser,
            ("add_output_flags", "add_log_flag", "add_scan_host_flags", "add_save_flag", "positive_int"),
        ),
    ),
    ExportersActionSpec(
        name=COMMAND_TRIGGER,
        help="Trigger discovered endpoints/exporters to your callback target.",
        runner_attr="run_trigger_stage",
        configure_parser=_make_configurator(
            configure_trigger_parser,
            ("add_output_flags", "add_log_flag", "add_scan_host_flags", "add_save_flag", "add_listener_flags"),
        ),
    ),
)


def _inventory_configurator(product: str) -> Callable[[argparse.ArgumentParser, ParserHelperSet], None]:
    def configure(parser: argparse.ArgumentParser, _helpers: ParserHelperSet) -> None:
        configure_inventory_parser(parser, product=product)

    return configure


_INVENTORY_COMMAND_SPECS = tuple(
    CommandSpec(
        name=module,
        help=f"Inventory and permissions for one {label} API endpoint.",
        runner_attr="run_inventory",
        runner_module="redposture_core.inventory_live",
        configure_parser=_inventory_configurator(module),
    )
    for module, label in PRODUCT_LABELS.items()
)


COMMAND_SPECS: tuple[CommandSpec, ...] = (
    CommandSpec(
        name="scan",
        help="Identify services across selected modules.",
        runner_attr="run_scan_stage",
        runner_module="redposture_core.stage_scan",
        configure_parser=_make_configurator(
            configure_scan_parser, ("add_output_flags", "add_log_flag", "add_save_flag")
        ),
    ),
    *_INVENTORY_COMMAND_SPECS,
    CommandSpec(
        name=COMMAND_WAZUH,
        help="Audit Wazuh Manager, Indexer and Dashboard access.",
        runner_attr="run_wazuh",
        runner_module="redposture_core.wazuh_live",
        configure_parser=lambda parser, _helpers: configure_wazuh_parser(parser),
    ),
    CommandSpec(
        name=COMMAND_VMWARE,
        help="Check VMware server credentials and CVEs or review saved inventory.",
        runner_attr="run_vmware_inventory",
        runner_module="redposture_core.vmware_inventory",
        configure_parser=lambda parser, _helpers: configure_vmware_inventory_parser(parser),
    ),
    CommandSpec(
        name=COMMAND_SPRAY,
        help="Verify supplied credentials on confirmed services.",
        runner_attr="run_spray_stage",
        runner_module="redposture_core.stage_spray",
        configure_parser=_make_configurator(
            configure_spray_parser, ("add_output_flags", "add_log_flag", "add_save_flag")
        ),
    ),
    CommandSpec(
        name=COMMAND_DOCKER_REGISTRY,
        help="Audit plain Docker Registry v2 / OCI exposure and image metadata.",
        runner_attr="run_docker_registry_stage",
        runner_module="redposture_core.modules.docker_registry.stage",
        configure_parser=_make_configurator(configure_docker_registry_parser, _HTTP_MODULE_HELPERS),
    ),
    CommandSpec(
        name=COMMAND_HARBOR,
        help="Audit Harbor registry exposure and image metadata.",
        runner_attr="run_harbor_stage",
        runner_module="redposture_core.modules.harbor.stage",
        configure_parser=_make_configurator(configure_harbor_parser, _HTTP_MODULE_HELPERS),
    ),
    CommandSpec(
        name=COMMAND_NEXUS,
        help="Audit Nexus Repository exposure and image metadata.",
        runner_attr="run_nexus_stage",
        runner_module="redposture_core.modules.nexus.stage",
        configure_parser=_make_configurator(configure_nexus_parser, _HTTP_MODULE_HELPERS),
    ),
    CommandSpec(
        name=COMMAND_GRAFANA,
        help="Audit Grafana auth exposure and datasource access.",
        runner_attr="run_grafana_stage",
        configure_parser=_make_configurator(configure_grafana_parser, _HTTP_MODULE_HELPERS),
    ),
    CommandSpec(
        name=COMMAND_KEYCLOAK,
        help="Audit Keycloak realm exposure, token access, and visible clients.",
        runner_attr="run_keycloak_stage",
        configure_parser=_make_configurator(configure_keycloak_parser, _HTTP_MODULE_HELPERS),
    ),
    CommandSpec(
        name=COMMAND_JENKINS,
        help="Audit Jenkins access, jobs, builds, plugins, and CVEs.",
        runner_attr="run_jenkins_stage",
        configure_parser=_make_configurator(configure_jenkins_parser, _HTTP_MODULE_HELPERS),
    ),
    CommandSpec(
        name=COMMAND_PORTAINER,
        help="Audit Portainer credentials, environments and visible resources.",
        runner_attr="run_portainer_stage",
        configure_parser=_make_configurator(
            configure_portainer_parser, _HTTP_MODULE_HELPERS + ("append_selected_defaults",)
        ),
    ),
    CommandSpec(
        name=COMMAND_SPARK,
        help="Audit Spark standalone Master UI and REST submission surface.",
        runner_attr="run_spark_stage",
        configure_parser=_make_configurator(configure_spark_parser, _HTTP_MODULE_HELPERS),
    ),
    CommandSpec(
        name=COMMAND_YARN,
        help="Audit Hadoop YARN ResourceManager and application access.",
        runner_attr="run_yarn_stage",
        configure_parser=_make_configurator(configure_yarn_parser, _HTTP_MODULE_HELPERS),
    ),
    CommandSpec(
        name=COMMAND_NOMAD,
        help="Audit HashiCorp Nomad access, tokens and visible resources.",
        runner_attr="run_nomad_stage",
        configure_parser=_make_configurator(configure_nomad_parser, _HTTP_MODULE_HELPERS),
    ),
    CommandSpec(
        name=COMMAND_JUPYTER,
        help="Audit Jupyter Server access, tokens and visible resources.",
        runner_attr="run_jupyter_stage",
        configure_parser=_make_configurator(configure_jupyter_parser, _HTTP_MODULE_HELPERS),
    ),
    CommandSpec(
        name=COMMAND_VAULT,
        help="Audit HashiCorp Vault seal state, token access, and visible secret engines.",
        runner_attr="run_vault_stage",
        configure_parser=_make_configurator(configure_vault_parser, _HTTP_MODULE_HELPERS),
    ),
    CommandSpec(
        name=COMMAND_PROXMOX,
        help="Audit Proxmox API with PVE API token and search leaked credentials in API responses.",
        runner_attr="run_proxmox_stage",
        configure_parser=_make_configurator(configure_proxmox_parser, _HTTP_MODULE_HELPERS),
    ),
    CommandSpec(
        name=COMMAND_GITLAB,
        help="Audit GitLab public/unprotected endpoints, public projects, token access, and cloning.",
        description=(
            "GitLab module checks login-page presence alongside public/unprotected endpoints, "
            "enumerates public projects by default, optionally validates PAT/GAT token API access "
            "and per-project capabilities (repo/issues/members), and can clone selected or all "
            "accessible repositories."
        ),
        runner_attr="run_gitlab_stage",
        configure_parser=_make_configurator(configure_gitlab_parser, _HTTP_MODULE_HELPERS),
    ),
    CommandSpec(
        name=COMMAND_CONSUL,
        help="Audit Consul API exposure, anonymous access, and agent SSRF via health checks.",
        description=(
            "Consul module detects Consul agents/servers by API responses, checks anonymous access to KV, services, "
            "agent members, and health checks, inspects script-check settings (EnableLocalScriptChecks / "
            "EnableRemoteScriptChecks), and can perform SSRF probes via temporary agent HTTP checks."
        ),
        runner_attr="run_consul_stage",
        configure_parser=_make_configurator(
            configure_consul_parser,
            (*_HTTP_MODULE_HELPERS_WITH_MIRROR, "scalar_port_type"),
        ),
    ),
    CommandSpec(
        name=COMMAND_KUBEAPI,
        help="Audit Kubernetes API exposure, auth requirements, and resource visibility.",
        description=(
            "Kubernetes API module checks whether the cluster API is reachable without authentication, "
            "supports Bearer token or Basic auth, and can enumerate namespaces, pods, and secrets "
            "visible to the current access level."
        ),
        runner_attr="run_kubeapi_stage",
        configure_parser=_make_configurator(configure_kubeapi_parser, _HTTP_MODULE_HELPERS),
    ),
    CommandSpec(
        name=COMMAND_MINIO,
        help="Audit MinIO exposure: detection, anonymous access, credential verification.",
        runner_attr="run_minio_stage",
        configure_parser=_make_configurator(configure_minio_parser, _HTTP_MODULE_HELPERS),
    ),
    CommandSpec(
        name=COMMAND_RABBITMQ,
        help="Audit RabbitMQ Management auth, tags, permissions, and queue topology.",
        runner_attr="run_rabbitmq_stage",
        configure_parser=_make_configurator(configure_rabbitmq_parser, (*_HTTP_MODULE_HELPERS, "positive_int")),
    ),
    CommandSpec(
        name=COMMAND_AIRFLOW,
        help="Audit Airflow exposure: detection, version, anonymous access, default/provided credentials.",
        runner_attr="run_airflow_stage",
        configure_parser=_make_configurator(configure_airflow_parser, _HTTP_MODULE_HELPERS),
    ),
    CommandSpec(
        name=COMMAND_POSTGRES,
        help="Audit Postgres auth exposure and risky privileges.",
        runner_attr="run_postgres_stage",
        configure_parser=_make_configurator(configure_postgres_parser, _DATASTORE_HELPERS_WITH_POSITIVE_INT),
        formatter_class=PostgresHelpFormatter,
    ),
    CommandSpec(
        name=COMMAND_MONGODB,
        help="Audit MongoDB auth exposure, database/collection visibility, and document dumps.",
        runner_attr="run_mongodb_stage",
        configure_parser=_make_configurator(configure_mongodb_parser, _DATASTORE_HELPERS_WITH_POSITIVE_INT),
        formatter_class=MongoDBHelpFormatter,
    ),
    CommandSpec(
        name=COMMAND_DOCKER,
        help="Audit exposed Docker Engine TCP API endpoints and inventory visibility.",
        description=(
            "Docker module detects Docker Engine API over plaintext/TLS TCP, checks auth/TLS requirements, "
            "optionally inventories containers/images/networks/volumes/system data, and can run an explicit "
            "Docker exec command in a selected existing container."
        ),
        runner_attr="run_docker_stage",
        configure_parser=_make_configurator(configure_docker_parser, _DATASTORE_HELPERS),
    ),
    CommandSpec(
        name=COMMAND_ORACLE,
        help="Audit Oracle listener, auth, PDB/CDB visibility, privileges, and explicit post-auth actions.",
        description=(
            "Oracle module detects TNS listener/database exposure, enumerates SID/service targets, "
            "checks credentials/defaults, and can run explicit enumeration, privesc, RCE/file/exfil actions."
        ),
        runner_attr="run_oracle_stage",
        configure_parser=_make_configurator(configure_oracle_parser, _DATASTORE_HELPERS_WITH_POSITIVE_INT),
    ),
    CommandSpec(
        name=COMMAND_CLICKHOUSE,
        help="Audit ClickHouse auth exposure and privileges.",
        runner_attr="run_clickhouse_stage",
        configure_parser=_make_configurator(configure_clickhouse_parser, _HTTP_MODULE_HELPERS),
    ),
    CommandSpec(
        name=COMMAND_REDIS,
        help="Audit Redis auth exposure and default credentials.",
        runner_attr="run_redis_stage",
        configure_parser=_make_configurator(configure_redis_parser, _HTTP_MODULE_HELPERS),
    ),
    CommandSpec(
        name=COMMAND_ETCD,
        help="Audit etcd API exposure and auth requirements.",
        runner_attr="run_etcd_stage",
        configure_parser=_make_configurator(configure_etcd_parser, _HTTP_MODULE_HELPERS),
    ),
    CommandSpec(
        name=COMMAND_QDRANT,
        help="Audit Qdrant collections exposure, dump collection info, and snapshot-recover SSRF.",
        description=(
            "Qdrant module checks anonymous access to /collections, lists and dumps collection metadata, "
            "probes collection update reachability with a no-op PATCH {} request, and can test SSRF "
            "via collection snapshot restore from a supplied URL."
        ),
        runner_attr="run_qdrant_stage",
        configure_parser=_make_configurator(configure_qdrant_parser, _HTTP_MODULE_HELPERS),
    ),
    CommandSpec(
        name=COMMAND_ELASTIC,
        help="Audit Elasticsearch exposure, auth, cluster/users endpoints, and secret discovery.",
        description=(
            "Elastic module detects Elasticsearch/OpenSearch API exposure, supports Basic/API key auth checks, "
            "collects _cat endpoints, cluster health/nodes, security users, and performs mapping-aware "
            "document/configuration discovery for potential secret leaks."
        ),
        runner_attr="run_elastic_stage",
        configure_parser=_make_configurator(configure_elastic_parser, _HTTP_MODULE_HELPERS),
    ),
    CommandSpec(
        name=COMMAND_GRPC,
        help="Audit gRPC services with transport/auth/reflection/health checks.",
        description=(
            "gRPC module fingerprints service transport (TLS/plaintext), auth requirements, and Reflection. "
            "Use --analyze to enumerate services/method descriptors and run per-service Health checks."
        ),
        runner_attr="run_grpc_stage",
        configure_parser=_make_configurator(configure_grpc_parser, _HTTP_MODULE_HELPERS),
    ),
    CommandSpec(
        name=COMMAND_KAFKA,
        help="Audit Kafka broker auth exposure and topic visibility.",
        runner_attr="run_kafka_stage",
        configure_parser=_make_configurator(configure_kafka_parser, _HTTP_MODULE_HELPERS),
    ),
    CommandSpec(
        name=COMMAND_ZOOKEEPER,
        help="Audit Apache ZooKeeper exposure, auth, transport, and znodes.",
        description=(
            "ZooKeeper module auto-detects plaintext/TLS ZooKeeper-compatible services, accepts only a "
            "confirmed Apache ZooKeeper implementation, and audits digest auth and znode visibility."
        ),
        runner_attr="run_zookeeper_stage",
        configure_parser=_make_configurator(configure_zookeeper_parser, (*_HTTP_MODULE_HELPERS, "positive_int")),
    ),
    CommandSpec(
        name=COMMAND_KEEPER,
        help="Audit ClickHouse Keeper exposure, auth, transport, quorum health, and znodes.",
        description=(
            "Keeper module auto-detects plaintext/TLS ZooKeeper-compatible services, accepts only a confirmed "
            "ClickHouse Keeper implementation, and audits digest auth, quorum telemetry, and znode visibility."
        ),
        runner_attr="run_keeper_stage",
        configure_parser=_make_configurator(configure_keeper_parser, (*_HTTP_MODULE_HELPERS, "positive_int")),
    ),
)

COMMAND_SPECS_BY_NAME: dict[str, CommandSpec] = {spec.name: spec for spec in COMMAND_SPECS}
EXPORTERS_ACTION_SPECS_BY_NAME: dict[str, ExportersActionSpec] = {spec.name: spec for spec in EXPORTERS_ACTION_SPECS}

DIRECT_RUNTIME_SPECS_BY_NAME: dict[str, ExportersActionSpec] = {
    COMMAND_COLLECT: EXPORTERS_ACTION_SPECS_BY_NAME[COMMAND_COLLECT],
    COMMAND_TRIGGER: EXPORTERS_ACTION_SPECS_BY_NAME[COMMAND_TRIGGER],
    COMMAND_SELFCERT: ExportersActionSpec(
        name=COMMAND_SELFCERT,
        help="Generate self-signed certificate material.",
        runner_attr="run_selfcert_stage",
        configure_parser=lambda _parser, _helpers: None,
    ),
}


def command_names_for_error() -> str:
    names = [COMMAND_EXPORTERS, *(spec.name for spec in COMMAND_SPECS), "--selfcert"]
    return ", ".join(names)


def configure_cli_subcommands(
    subparsers: argparse._SubParsersAction[Any],
    *,
    parser_class: type[argparse.ArgumentParser],
    helpers: ParserHelperSet,
) -> None:
    exporters_parser = subparsers.add_parser(
        COMMAND_EXPORTERS,
        help="Unified exporter workflows: collect/trigger.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    exporters_subparsers = exporters_parser.add_subparsers(
        dest="exporters_action",
        required=True,
        parser_class=parser_class,
    )
    for action_spec in EXPORTERS_ACTION_SPECS:
        child = exporters_subparsers.add_parser(
            action_spec.name,
            help=action_spec.help,
            formatter_class=argparse.ArgumentDefaultsHelpFormatter,
        )
        action_spec.configure_parser(child, helpers)

    for spec in COMMAND_SPECS:
        parser_kwargs: dict[str, Any] = {
            "help": spec.help,
            "formatter_class": spec.formatter_class or argparse.ArgumentDefaultsHelpFormatter,
        }
        if spec.description is not None:
            parser_kwargs["description"] = spec.description
        module_parser = subparsers.add_parser(spec.name, **parser_kwargs)
        spec.configure_parser(module_parser, helpers)
        if spec.name in {
            COMMAND_MINIO,
            COMMAND_DOCKER,
            COMMAND_MONGODB,
            COMMAND_ELASTIC,
            COMMAND_REDIS,
            COMMAND_POSTGRES,
        }:
            module_parser.set_defaults(_ui_standard_export=True)


__all__ = [
    "COMMAND_CLICKHOUSE",
    "COMMAND_COLLECT",
    "COMMAND_CONSUL",
    "COMMAND_DOCKER",
    "COMMAND_ELASTIC",
    "COMMAND_ETCD",
    "COMMAND_EXPORTERS",
    "COMMAND_GITLAB",
    "COMMAND_GRAFANA",
    "COMMAND_GRPC",
    "COMMAND_KAFKA",
    "COMMAND_JENKINS",
    "COMMAND_KUBEAPI",
    "COMMAND_LISTEN",
    "COMMAND_MINIO",
    "COMMAND_RABBITMQ",
    "COMMAND_AIRFLOW",
    "COMMAND_MONGODB",
    "COMMAND_ORACLE",
    "COMMAND_POSTGRES",
    "COMMAND_PROXMOX",
    "COMMAND_QDRANT",
    "COMMAND_REDIS",
    "COMMAND_DOCKER_REGISTRY",
    "COMMAND_HARBOR",
    "COMMAND_NEXUS",
    "COMMAND_SELFCERT",
    "COMMAND_TRIGGER",
    "COMMAND_ZOOKEEPER",
    "COMMAND_KEEPER",
    "AUDIT_MODULE_NAMES",
    "COMMAND_SPECS",
    "COMMAND_SPECS_BY_NAME",
    "CommandSpec",
    "DIRECT_RUNTIME_SPECS_BY_NAME",
    "EXPORTERS_ACTION_SPECS",
    "EXPORTERS_ACTION_SPECS_BY_NAME",
    "ExportersActionSpec",
    "ParserHelperSet",
    "resolve_command_runner",
    "command_names_for_error",
    "configure_cli_subcommands",
]
