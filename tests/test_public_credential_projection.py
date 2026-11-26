"""Actual runtime carrier/path contracts, never product/API truth.

These tests call no detect/auth/data/RCE hooks. Opaque values are intentionally
carrier markers, not vendor verifier fixtures or upstream type validation.
"""

from __future__ import annotations

import json
from copy import deepcopy
from importlib import import_module

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.cli_args import parse_args
from redposture_core.console import Console
from redposture_core.stage_runtime import AuditCommandRunner, AuditCredentialRun

MISSING = object()

CASES = [
    {
        "id": "P1-01",
        "module": "clickhouse",
        "path": "attempted_credentials[].credential_capabilities.admin_capability",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "credential_capabilities.admin_capability",
        "carrier_field": "credential_capabilities",
        "data_kind": "bool",
        "stage_factory": "redposture_core.modules.clickhouse.stage::build_clickhouse_spec",
    },
    {
        "id": "P1-02",
        "module": "clickhouse",
        "path": "attempted_credentials[].credential_capabilities.read_capability",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "credential_capabilities.read_capability",
        "carrier_field": "credential_capabilities",
        "data_kind": "bool",
        "stage_factory": "redposture_core.modules.clickhouse.stage::build_clickhouse_spec",
    },
    {
        "id": "P1-03",
        "module": "clickhouse",
        "path": "credential_attempts[].credential_capabilities.admin_capability",
        "kind": "TYPED_CREDENTIAL_ATTEMPT",
        "root_field": "credential_capabilities.admin_capability",
        "carrier_field": "credential_capabilities",
        "data_kind": "bool",
        "stage_factory": "redposture_core.modules.clickhouse.stage::build_clickhouse_spec",
    },
    {
        "id": "P1-04",
        "module": "clickhouse",
        "path": "credential_attempts[].credential_capabilities.read_capability",
        "kind": "TYPED_CREDENTIAL_ATTEMPT",
        "root_field": "credential_capabilities.read_capability",
        "carrier_field": "credential_capabilities",
        "data_kind": "bool",
        "stage_factory": "redposture_core.modules.clickhouse.stage::build_clickhouse_spec",
    },
    {
        "id": "P1-05",
        "module": "docker-registry",
        "path": "attempted_credentials[].status",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "status",
        "carrier_field": "status",
        "data_kind": "status",
        "stage_factory": "redposture_core.modules.docker_registry.stage::build_docker_registry_spec",
    },
    {
        "id": "P1-06",
        "module": "elastic",
        "path": "attempted_credentials[].auth_error_detail",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "auth_error_detail",
        "carrier_field": "auth_error_detail",
        "data_kind": "diagnostic",
        "stage_factory": "redposture_core.modules.elastic.stage::build_elastic_spec",
    },
    {
        "id": "P1-07",
        "module": "elastic",
        "path": "attempted_credentials[].auth_probe_http_status",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "auth_probe_http_status",
        "carrier_field": "auth_probe_http_status",
        "data_kind": "http_status",
        "stage_factory": "redposture_core.modules.elastic.stage::build_elastic_spec",
    },
    {
        "id": "P1-08",
        "module": "elastic",
        "path": "attempted_credentials[].credential_cluster_access",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "credential_cluster_access",
        "carrier_field": "credential_cluster_access",
        "data_kind": "enum",
        "stage_factory": "redposture_core.modules.elastic.stage::build_elastic_spec",
    },
    {
        "id": "P1-09",
        "module": "elastic",
        "path": "attempted_credentials[].credential_delete_access",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "credential_delete_access",
        "carrier_field": "credential_delete_access",
        "data_kind": "enum",
        "stage_factory": "redposture_core.modules.elastic.stage::build_elastic_spec",
    },
    {
        "id": "P1-10",
        "module": "elastic",
        "path": "attempted_credentials[].credential_documents_access",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "credential_documents_access",
        "carrier_field": "credential_documents_access",
        "data_kind": "enum",
        "stage_factory": "redposture_core.modules.elastic.stage::build_elastic_spec",
    },
    {
        "id": "P1-11",
        "module": "elastic",
        "path": "attempted_credentials[].credential_indices_access",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "credential_indices_access",
        "carrier_field": "credential_indices_access",
        "data_kind": "enum",
        "stage_factory": "redposture_core.modules.elastic.stage::build_elastic_spec",
    },
    {
        "id": "P1-12",
        "module": "elastic",
        "path": "attempted_credentials[].credential_indices_count",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "credential_indices_count",
        "carrier_field": "credential_indices_count",
        "data_kind": "count",
        "stage_factory": "redposture_core.modules.elastic.stage::build_elastic_spec",
    },
    {
        "id": "P1-13",
        "module": "elastic",
        "path": "attempted_credentials[].credential_nodes_access",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "credential_nodes_access",
        "carrier_field": "credential_nodes_access",
        "data_kind": "enum",
        "stage_factory": "redposture_core.modules.elastic.stage::build_elastic_spec",
    },
    {
        "id": "P1-14",
        "module": "elastic",
        "path": "attempted_credentials[].credential_nodes_count",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "credential_nodes_count",
        "carrier_field": "credential_nodes_count",
        "data_kind": "count",
        "stage_factory": "redposture_core.modules.elastic.stage::build_elastic_spec",
    },
    {
        "id": "P1-15",
        "module": "elastic",
        "path": "attempted_credentials[].credential_probe_cleanup",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "credential_probe_cleanup",
        "carrier_field": "credential_probe_cleanup",
        "data_kind": "enum",
        "stage_factory": "redposture_core.modules.elastic.stage::build_elastic_spec",
    },
    {
        "id": "P1-16",
        "module": "elastic",
        "path": "attempted_credentials[].credential_users_access",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "credential_users_access",
        "carrier_field": "credential_users_access",
        "data_kind": "enum",
        "stage_factory": "redposture_core.modules.elastic.stage::build_elastic_spec",
    },
    {
        "id": "P1-17",
        "module": "elastic",
        "path": "attempted_credentials[].credential_users_count",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "credential_users_count",
        "carrier_field": "credential_users_count",
        "data_kind": "count",
        "stage_factory": "redposture_core.modules.elastic.stage::build_elastic_spec",
    },
    {
        "id": "P1-18",
        "module": "elastic",
        "path": "attempted_credentials[].credential_write_access",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "credential_write_access",
        "carrier_field": "credential_write_access",
        "data_kind": "enum",
        "stage_factory": "redposture_core.modules.elastic.stage::build_elastic_spec",
    },
    {
        "id": "P1-19",
        "module": "elastic",
        "path": "attempted_credentials[].network_attempted",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "network_attempted",
        "carrier_field": "network_attempted",
        "data_kind": "bool",
        "stage_factory": "redposture_core.modules.elastic.stage::build_elastic_spec",
    },
    {
        "id": "P1-20",
        "module": "elastic",
        "path": "attempted_credentials[].verification_capability",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "verification_capability",
        "carrier_field": "verification_capability",
        "data_kind": "enum",
        "stage_factory": "redposture_core.modules.elastic.stage::build_elastic_spec",
    },
    {
        "id": "P1-21",
        "module": "gitlab",
        "path": "attempted_credentials[].credential_verification_reason",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "credential_verification_reason",
        "carrier_field": "credential_verification_reason",
        "data_kind": "diagnostic",
        "stage_factory": "redposture_core.modules.gitlab.stage::build_gitlab_spec",
    },
    {
        "id": "P1-22",
        "module": "gitlab",
        "path": "attempted_credentials[].token_capability",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "token_capability",
        "carrier_field": "token_capability",
        "data_kind": "enum",
        "stage_factory": "redposture_core.modules.gitlab.stage::build_gitlab_spec",
    },
    {
        "id": "P1-23",
        "module": "harbor",
        "path": "attempted_credentials[].status",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "status",
        "carrier_field": "status",
        "data_kind": "status",
        "stage_factory": "redposture_core.modules.harbor.stage::build_harbor_spec",
    },
    {
        "id": "P1-24",
        "module": "kafka",
        "path": "attempted_credentials[].credential_capabilities.topic_count",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "credential_capabilities.topic_count",
        "carrier_field": "credential_capabilities",
        "data_kind": "count",
        "stage_factory": "redposture_core.modules.kafka.stage::build_kafka_spec",
    },
    {
        "id": "P1-25",
        "module": "kafka",
        "path": "attempted_credentials[].provided_credentials_ok",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "provided_credentials_ok",
        "carrier_field": "provided_credentials_ok",
        "data_kind": "bool",
        "stage_factory": "redposture_core.modules.kafka.stage::build_kafka_spec",
    },
    {
        "id": "P1-26",
        "module": "kafka",
        "path": "credential_attempts[].ok",
        "kind": "TYPED_CREDENTIAL_ATTEMPT",
        "root_field": "ok",
        "carrier_field": "ok",
        "data_kind": "bool",
        "stage_factory": "redposture_core.modules.kafka.stage::build_kafka_spec",
    },
    {
        "id": "P1-27",
        "module": "kubeapi",
        "path": "attempted_credentials[].auth_observed_identity",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "auth_observed_identity",
        "carrier_field": "auth_observed_identity",
        "data_kind": "enum",
        "stage_factory": "redposture_core.modules.kubeapi.stage::build_kubeapi_spec",
    },
    {
        "id": "P1-28",
        "module": "kubeapi",
        "path": "attempted_credentials[].auth_verification_method",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "auth_verification_method",
        "carrier_field": "auth_verification_method",
        "data_kind": "enum",
        "stage_factory": "redposture_core.modules.kubeapi.stage::build_kubeapi_spec",
    },
    {
        "id": "P1-29",
        "module": "nexus",
        "path": "attempted_credentials[].status",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "status",
        "carrier_field": "status",
        "data_kind": "status",
        "stage_factory": "redposture_core.modules.nexus.stage::build_nexus_spec",
    },
    {
        "id": "P1-35",
        "module": "postgres",
        "path": "attempted_credentials[].credential_capabilities.can_read_tables",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "credential_capabilities.can_read_tables",
        "carrier_field": "credential_capabilities",
        "data_kind": "bool",
        "stage_factory": "redposture_core.modules.postgres.stage::build_postgres_spec",
    },
    {
        "id": "P1-36",
        "module": "postgres",
        "path": "attempted_credentials[].credential_capabilities.database_count",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "credential_capabilities.database_count",
        "carrier_field": "credential_capabilities",
        "data_kind": "count",
        "stage_factory": "redposture_core.modules.postgres.stage::build_postgres_spec",
    },
    {
        "id": "P1-37",
        "module": "postgres",
        "path": "attempted_credentials[].credential_verification",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "credential_verification",
        "carrier_field": "credential_verification",
        "data_kind": "enum",
        "stage_factory": "redposture_core.modules.postgres.stage::build_postgres_spec",
    },
    {
        "id": "P1-38",
        "module": "postgres",
        "path": "attempted_credentials[].credential_verified",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "credential_verified",
        "carrier_field": "credential_verified",
        "data_kind": "bool",
        "stage_factory": "redposture_core.modules.postgres.stage::build_postgres_spec",
    },
    {
        "id": "P1-39",
        "module": "postgres",
        "path": "attempted_credentials[].password_sent",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "password_sent",
        "carrier_field": "password_sent",
        "data_kind": "bool",
        "stage_factory": "redposture_core.modules.postgres.stage::build_postgres_spec",
    },
    {
        "id": "P1-40",
        "module": "postgres",
        "path": "attempted_credentials[].startup_complete",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "startup_complete",
        "carrier_field": "startup_complete",
        "data_kind": "bool",
        "stage_factory": "redposture_core.modules.postgres.stage::build_postgres_spec",
    },
    {
        "id": "P1-41",
        "module": "proxmox",
        "path": "attempted_credentials[].auth_method",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "auth_method",
        "carrier_field": "auth_method",
        "data_kind": "enum",
        "stage_factory": "redposture_core.modules.proxmox.stage::build_proxmox_spec",
    },
    {
        "id": "P1-42",
        "module": "proxmox",
        "path": "attempted_credentials[].status",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "status",
        "carrier_field": "status",
        "data_kind": "status",
        "stage_factory": "redposture_core.modules.proxmox.stage::build_proxmox_spec",
    },
    {
        "id": "P1-43",
        "module": "rabbitmq",
        "path": "attempted_credentials[].credential_error",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "credential_error",
        "carrier_field": "credential_error",
        "data_kind": "diagnostic",
        "stage_factory": "redposture_core.modules.rabbitmq.stage::build_rabbitmq_spec",
    },
    {
        "id": "P1-44",
        "module": "rabbitmq",
        "path": "attempted_credentials[].credential_http_status",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "credential_http_status",
        "carrier_field": "credential_http_status",
        "data_kind": "http_status",
        "stage_factory": "redposture_core.modules.rabbitmq.stage::build_rabbitmq_spec",
    },
    {
        "id": "P1-45",
        "module": "redis",
        "path": "attempted_credentials[].key_count",
        "kind": "COMMON_ATTEMPTED_LEDGER",
        "root_field": "key_count",
        "carrier_field": "key_count",
        "data_kind": "count",
        "stage_factory": "redposture_core.modules.redis.stage::build_redis_spec",
    },
]


def _put(payload, path, value):
    keys = path.split(".")
    target = payload
    for key in keys[:-1]:
        target = target.setdefault(key, {})
    if value is MISSING:
        target.pop(keys[-1], None)
    else:
        target[keys[-1]] = deepcopy(value)


def _get(payload, path):
    value = payload
    for key in path.split("."):
        if not isinstance(value, dict) or key not in value:
            return MISSING
        value = value[key]
    return value


def _values(case):
    kind = case["data_kind"]
    if kind == "bool":
        return [True, False, None, MISSING]
    if kind == "count":
        return [7, 0, None, MISSING]
    if kind == "http_status":
        return [200, 403, None, MISSING]
    if kind == "status":
        return ["valid_credentials", "auth_required", None, MISSING]
    if kind == "diagnostic":
        if case["root_field"] == "auth_error_detail":
            return [
                {"auth_endpoint": "/_security/_authenticate", "message": "first-" + "x" * 2048},
                {"auth_endpoint": "/_security/_authenticate", "message": "second-" + "y" * 2048},
                None,
                MISSING,
            ]
        return ["qa-carrier-first full reason", "qa-carrier-second full reason", None, MISSING]
    return ["qa-carrier-first", "qa-carrier-second", None, MISSING]


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["id"] + ":" + c["module"] + ":" + c["path"])
def test_parent_to_attempt_alias_keeps_own_actor_and_null_or_missing(case):
    module = case["module"]
    root_path = case["root_field"]
    values = _values(case)
    raw = []
    for value in values:
        payload = {
            "host": "127.0.0.1",
            "port": 1234,
            "module": module,
            "service": module,
            "status": "valid_credentials",
        }
        _put(payload, root_path, value)
        raw.append(payload)
    if case["kind"] == "COMMON_ATTEMPTED_LEDGER":
        # Use the actual module factory and immutable typed records, not a
        # hand-written ModuleAuditSpec which might accidentally add a key.
        args = parse_args([module, "-t", "127.0.0.1:1234"])
        stage = import_module("redposture_core.modules." + module.replace("-", "_") + ".stage")
        spec = getattr(stage, "build_" + module.replace("-", "_") + "_spec")(args)
        if case["carrier_field"] != "status":
            assert case["carrier_field"] in spec.credential_attempt_detail_fields
        runner = AuditCommandRunner(args=args, spec=spec, logger=None, console=Console())
        records = [AuditRecord.from_mapping(v, module=module, service=module) for v in raw]
        history = [
            (AuditCredentialRun("same", "qa-password-" + str(i), source="provided"), record)
            for i, record in enumerate(records)
        ]
        selected_payload = {
            "host": "127.0.0.1",
            "port": 1234,
            "module": module,
            "service": module,
            "status": "detected",
            "qa_unconfigured_state": True,
        }
        if case["carrier_field"] != "status":
            selected_payload[case["carrier_field"]] = (
                {"selected_only": "neverborrow"} if "." in root_path else "qa-selected-only"
            )
        selected = AuditRecord.from_mapping(selected_payload, module=module, service=module)
        output = json.loads(json.dumps(runner._with_attempted_credentials(selected, history, force=True).to_dict()))
        attempts = output["attempted_credentials"]
        assert output["status"] == "detected"
        assert all("qa_unconfigured_state" not in row for row in attempts)
        assert [(r["username"], r["password"]) for r in attempts] == [
            ("same", "qa-password-" + str(i)) for i in range(len(values))
        ]
        for index, record in enumerate(records):
            expected = record.status if root_path == "status" else _get(record.to_dict(), root_path)
            if values[index] is not MISSING and root_path != "status":
                # A present input must survive the typed boundary; comparing
                # two missing lookups must never make this carrier pass.
                assert expected is not MISSING
                assert type(expected) is type(values[index])
                assert expected == values[index]
            actual = _get(attempts[index], root_path)
            if expected is MISSING:
                assert actual is MISSING
            else:
                assert type(actual) is type(expected)
                assert actual == expected
        # Missing whole detail fields stay missing, even when selected record
        # has a value. Typed status alone normalizes missing/null to unknown.
        if "." not in root_path and root_path != "status":
            assert case["carrier_field"] not in attempts[-1]
    else:
        # The three credential_attempts aliases cross the typed model, not the
        # shared attempted_credentials ledger. Known ok is bool/null and always
        # serialized; nested capability dict leaves preserve null vs missing.
        attempts_in = []
        for index, value in enumerate(values):
            item = {"username": "same", "password": "qa-password-" + str(index), "ok": True}
            _put(item, root_path, value)
            attempts_in.append(item)
        model = AuditRecord.from_mapping(
            {
                "host": "127.0.0.1",
                "port": 1234,
                "module": module,
                "service": module,
                "status": "valid_credentials",
                "credential_attempts": attempts_in,
            },
            module=module,
            service=module,
        )
        attempts = json.loads(json.dumps(model.to_dict()))["credential_attempts"]
        assert [(r["username"], r["password"]) for r in attempts] == [
            ("same", "qa-password-" + str(i)) for i in range(len(values))
        ]
        for index, value in enumerate(values):
            expected = None if root_path == "ok" and value is MISSING else value
            actual = _get(attempts[index], root_path)
            if expected is MISSING:
                assert actual is MISSING
            else:
                assert type(actual) is type(expected)
                assert actual == expected
