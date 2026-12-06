"""Read-only applicability assessment for catalogued CVEs.

This module never sends exploit-shaped requests. It compares the detected
product/component version with the bundled range and evaluates only explicit,
target-bound facts collected by ordinary read-only product APIs.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from .cve_components import component_inventory

# CNA descriptions explicitly state these additional prerequisites. The fact
# keys are deliberately separate from generic auth/capability fields: a valid
# login or a product's broad "RCE" capability must not satisfy a CVE-specific
# configuration requirement.
_CONDITION_REQUIREMENTS: dict[str, tuple[tuple[str, str], ...]] = {
    "CVE-2026-71366": (
        ("awx.notification_template_author", "Selected identity can author notification templates"),
        ("awx.notification_backend_egress_unrestricted", "Affected notification backend lacks egress restrictions"),
    ),
    "CVE-2026-16544": (("awx.websocket_event_stream_enabled", "The affected websocket event stream is available"),),
    "CVE-2026-88941": (
        ("ksc.windows_server", "The affected Administration Server distribution is Windows"),
        ("ksc.network_agent_module_present", "The affected Windows Network Agent module is present"),
        ("ksc.local_os_access", "Local operating-system access is available independently of API login"),
    ),
    "CVE-2020-25045": (
        ("ksc.windows_server", "The affected installer is for Windows"),
        ("ksc.installer_execution_context", "The vulnerable installer is being used, not merely an installed server"),
        ("ksc.local_os_access", "The local installation attack context is available"),
    ),
    "CVE-2026-111497": (
        ("ksc.web_console_brotli_traffic_path", "Web Console processes traffic through the affected Brotli component"),
    ),
    "CVE-2026-29514": (
        (
            "netbox.template_author_permission",
            "Selected identity can author an affected export or configuration template",
        ),
    ),
    "CVE-2024-36460": (("zabbix.frontend_audit_log_read", "The relevant identity can read frontend audit logs"),),
    "CVE-2026-108142": (
        ("veeam.affected_deployment", "The deployment is Windows VBR or Veeam Software Appliance"),
        ("veeam.cdp_coordinator_enabled", "The CDP Coordinator service is enabled"),
    ),
    "CVE-2026-20253": (
        ("splunk.self_managed_enterprise", "The deployment is self-managed Splunk Enterprise"),
        ("splunk.postgresql_sidecar_enabled", "The PostgreSQL sidecar service is enabled"),
    ),
    "CVE-2024-24824": (
        ("graylog.cluster_configuration_edit", "The relevant identity can create and edit cluster configuration"),
    ),
    "CVE-2026-103264": (("fleetdm.apple_mdm", "Fleet manages iOS or iPadOS devices"),),
    "CVE-2026-112340": (
        ("wazuh.manager_proxy_authorization_override", "The affected Manager proxy permits overriding Authorization"),
    ),
    "CVE-2020-11978": (
        ("airflow.cve_2020_11978_example_dag_present", "Affected example_trigger_target_dag is visible"),
    ),
    "CVE-2022-24288": (("airflow.example_dags_present", "Affected example DAG is present"),),
    "CVE-2024-45498": (
        ("airflow.cve_2024_45498_example_dag_present", "Affected read_dataset_event_from_classic DAG is visible"),
    ),
    "CVE-2024-45034": (
        ("airflow.dag_folder_source_write", "Selected actor can add local settings to the DAG source folder"),
    ),
    "CVE-2026-58076": (
        ("airflow.dag_executor_config_author", "Selected DAG author can supply operator executor_config"),
    ),
    "CVE-2026-67587": (
        ("airflow.task_execution_next_kwargs_control", "Selected DAG author can control task next_kwargs"),
    ),
    "CVE-2023-44981": (("zookeeper.quorum_sasl_enabled", "SASL quorum authentication is enabled"),),
    "CVE-2018-8012": (("zookeeper.quorum_configuration_present", "ZooKeeper quorum configuration is present"),),
    "CVE-2018-12608": (("docker.non_windows_platform", "Docker host is a non-Windows platform"),),
    "CVE-2024-41110": (("docker.authz_plugins_enabled", "Docker authorization plugin is enabled"),),
    "CVE-2024-6873": (("clickhouse.native_interface_enabled", "ClickHouse native protocol interface is enabled"),),
    "CVE-2014-3120": (("elasticsearch.dynamic_scripting_enabled", "Dynamic scripting is enabled"),),
    "CVE-2026-72649": (("elasticsearch.ml_model_management_available", "Machine-learning capacity is available"),),
    "CVE-2026-78607": (
        ("elasticsearch.custom_inference_configured", "Affected custom inference service is configured"),
        (
            "elasticsearch.custom_inference_secret_configured",
            "Affected custom inference service has secret-backed settings",
        ),
        (
            "elasticsearch.inference_execution_allowed",
            "Selected identity has the inference execution privilege",
        ),
    ),
    "CVE-2018-8971": (("gitlab.auth0_integration_configured", "Auth0 integration is configured"),),
    "CVE-2019-6793": (("gitlab.jira_integration_configured", "Jira integration is configured"),),
    "CVE-2019-13121": (("gitlab.github_integration_configured", "GitHub project integration is configured"),),
    "CVE-2019-15728": (("gitlab.kubernetes_integration_configured", "Kubernetes integration is configured"),),
    "CVE-2019-15730": (("gitlab.jira_integration_configured", "Jira integration is configured"),),
    "CVE-2019-19628": (("gitlab.maven_registry_enabled", "Maven package registry is enabled"),),
    "CVE-2020-10953": (("gitlab.npm_registry_enabled", "NPM package registry is enabled"),),
    "CVE-2020-10956": (("gitlab.project_import_enabled", "Affected project-import feature is available"),),
    "CVE-2020-13309": (
        (
            "gitlab.project_maintainers_can_configure_mirroring",
            "Project Maintainers are allowed to configure repository mirroring",
        ),
    ),
    "CVE-2021-22175": (("gitlab.webhook_internal_requests_enabled", "Internal-network webhook requests are enabled"),),
    "CVE-2021-22214": (("gitlab.webhook_internal_requests_enabled", "Internal-network webhook requests are enabled"),),
    "CVE-2022-0136": (("gitlab.project_import_enabled", "Project import is enabled"),),
    "CVE-2022-1680": (
        ("gitlab.group_saml_sso_configured", "Group SAML SSO is configured"),
        ("gitlab.scim_enabled", "SCIM provisioning is enabled"),
        ("gitlab.premium_subscription", "Premium subscription is present"),
    ),
    "CVE-2024-4024": (("gitlab.bitbucket_oauth_configured", "Bitbucket OAuth provider is configured"),),
    "CVE-2024-8977": (("gitlab.product_analytics_enabled", "Product Analytics is configured and enabled"),),
    "CVE-2026-75871": (
        ("gitlab.duo_agent_platform_enabled", "Duo Agent Platform is enabled for the GitLab instance"),
        ("gitlab.duo_agent_platform_available", "Selected identity has Duo Agent Platform access"),
    ),
    "CVE-2026-33413": (("etcd.authentication_enabled", "etcd authentication is enabled"),),
    "CVE-2022-29153": (("consul.http_health_check_redirects_enabled", "HTTP health checks follow redirects"),),
    "CVE-2023-1387": (("grafana.url_login_enabled", "Grafana url_login is enabled"),),
    "CVE-2023-3128": (("grafana.azure_oauth_multitenant", "Azure AD OAuth uses a multi-tenant app"),),
    "CVE-2024-9264": (
        ("grafana.sql_expressions_enabled", "SQL Expressions is enabled"),
        ("grafana.duckdb_available", "DuckDB is available to the affected feature"),
    ),
    "CVE-2025-41115": (
        ("grafana.scim_feature_enabled", "Grafana SCIM feature flag is enabled"),
        ("grafana.scim_user_sync_enabled", "SCIM user sync is enabled"),
    ),
    "CVE-2026-14199": (
        ("grafana.auth_proxy_enabled", "Auth Proxy authentication is configured"),
        ("grafana.identity_cache_enabled", "Identity caching has a positive sync TTL"),
    ),
    "CVE-2019-16097": (
        ("harbor.database_auth_backend", "Harbor uses the database authentication backend"),
        ("harbor.self_registration_enabled", "Self-registration is enabled"),
    ),
    "CVE-2023-28432": (("minio.distributed_deployment", "MinIO uses a distributed deployment"),),
    "CVE-2026-11933": (("mongodb.server_side_javascript_enabled", "Server-side JavaScript is enabled"),),
    "CVE-2026-82067": (
        ("mongodb.authorization_disabled_by_config", "MongoDB authorization is disabled by the affected configuration"),
    ),
    "CVE-2026-82070": (("mongodb.monitoring_privilege", "Selected identity has monitoring-level privileges"),),
    "CVE-2026-82071": (("mongodb.collection_write_privilege", "Selected identity has collection-write privileges"),),
    "CVE-2025-9868": (("nexus.remote_browser_plugin_available", "Nexus 2 Remote Browser plugin is available"),),
    "CVE-2026-10748": (("nexus.nx_licensing_create_permission", "Identity has nx-licensing-create permission"),),
    "CVE-2026-14504": (
        (
            "nexus.affected_hosted_repository_present",
            "Affected Swift, Terraform, or Conda hosted repository is present",
        ),
        ("nexus_repository_read_permission", "Identity has read/browse permission for that repository"),
    ),
    "CVE-2026-5189": (("nexus.orient_binary_listener_enabled", "Nexus Orient binary listener is enabled"),),
    "CVE-2026-77124": (
        ("nexus.script_execution_disabled", "Script creation is administratively disabled"),
        ("nexus.script_run_permission", "Identity has nexus:script:*:run permission"),
    ),
    "CVE-2026-11403": (
        ("nexus.format_api_key_realm_enabled", "An affected format-specific API-key realm is enabled"),
        ("nexus.target_user_has_active_api_key", "Target user has an active API key"),
    ),
    "CVE-2023-23612": (
        (
            "opensearch.idp_role_claim_extraction_enabled",
            "An enabled SAML/OpenID Connect domain extracts role claims",
        ),
        (
            "opensearch.idp_allows_whitespace_in_role_names",
            "Identity provider accepts leading/trailing whitespace in role names",
        ),
        (
            "opensearch.trimmed_role_collision_or_creation_available",
            "A trimmed role collision exists or the user can create the matching role",
        ),
    ),
    "CVE-2026-25628": (("qdrant.logger_endpoint_available", "Affected logger endpoint is available"),),
    "CVE-2026-57211": (
        ("rabbitmq.windows_host", "RabbitMQ runs on Windows"),
        ("rabbitmq.multiple_management_extensions_enabled", "Multiple management extensions are enabled"),
    ),
    "CVE-2026-57216": (
        ("rabbitmq.proxy_protocol_trusted", "Traffic is accepted through a trusted PROXY-protocol path"),
        ("rabbitmq.loopback_bound_backend", "Backend listener is loopback-bound"),
    ),
    "CVE-2026-57219": (
        ("rabbitmq.management_plugin_enabled", "RabbitMQ management plugin is enabled"),
        ("rabbitmq.oauth_client_secret_configured", "OAuth client secret is configured"),
    ),
    "CVE-2021-21309": (("redis.32_bit_build", "Redis is built for a 32-bit platform"),),
    "CVE-2021-32626": (("redis.eval_command_allowed", "Selected identity can run EVAL"),),
    "CVE-2021-32627": (
        ("redis.stream_limit_config_change_allowed", "Selected identity may change both affected stream limits"),
    ),
    "CVE-2021-32628": (
        ("redis.ziplist_limit_config_change_allowed", "Selected identity may change an affected ziplist limit"),
    ),
    "CVE-2021-32687": (
        ("redis.intset_limit_config_change_allowed", "Selected identity may change set-max-intset-entries"),
    ),
    "CVE-2021-32761": (
        ("redis.32_bit_build", "Redis is built for a 32-bit platform"),
        ("redis.proto_max_bulk_len_change_allowed", "Selected identity may change proto-max-bulk-len"),
    ),
    "CVE-2021-41099": (("redis.proto_max_bulk_len_change_allowed", "Selected identity may change proto-max-bulk-len"),),
    "CVE-2022-24834": (("redis.eval_command_allowed", "Selected identity can run EVAL"),),
    "CVE-2024-31449": (("redis.eval_command_allowed", "Selected identity can run EVAL"),),
    "CVE-2025-46817": (("redis.eval_command_allowed", "Selected identity can run EVAL"),),
    "CVE-2025-49844": (("redis.eval_command_allowed", "Selected identity can run EVAL"),),
    "CVE-2026-23631": (
        ("redis.eval_command_allowed", "Selected identity can run EVAL"),
        (
            "redis.replica_read_only_exploitable",
            "Replica is writable or selected identity can disable replica-read-only",
        ),
    ),
    "CVE-2026-25243": (("redis.restore_command_allowed", "Selected identity is allowed to run RESTORE"),),
    "CVE-2025-11539": (
        ("grafana.renderer_reachable", "Grafana image renderer is reachable"),
        ("grafana.renderer_token_known", "Renderer authentication token is known"),
    ),
    "CVE-2018-15727": (("grafana.ldap_or_oauth_identity_present", "An LDAP/OAuth identity is present"),),
    "CVE-2020-13379": (("grafana.avatar_proxy_available", "Affected avatar proxy feature is available"),),
    "CVE-2022-31130": (("grafana.authenticated_plugin_proxy_used", "Authenticated plugin/data-source proxy is used"),),
    "CVE-2025-3260": (("grafana.dashboard_api_enabled", "Dashboard API surface is enabled"),),
    "CVE-2025-47889": (("jenkins.wso2_security_realm_active", "WSO2 OAuth is the active Jenkins security realm"),),
    "CVE-2026-84669": (
        ("jenkins.allure_report_published", "A job publishes an Allure report"),
        ("jenkins.item_read_permission", "Selected identity has Item/Read permission on that job"),
    ),
    "CVE-2023-28434": (
        ("minio.wildcard_s3_permission", "Selected identity has arn:aws:s3:::* permission"),
        ("minio.console_api_enabled", "MinIO Console API is enabled"),
    ),
    "CVE-2021-21287": (("minio.browser_url_import_available", "Affected Browser API URL-import path is available"),),
    "CVE-2022-24842": (("minio.service_account_creation_permission", "Selected identity can create service accounts"),),
    "CVE-2024-10979": (("postgres.plperl_extension_present", "PL/Perl extension is installed"),),
    "CVE-2026-14671": (("postgres.refint_module_present", "refint module is present"),),
    "CVE-2026-14677": (
        ("postgres.32_bit_build", "PostgreSQL is built for a 32-bit platform"),
        ("postgres.pltcl_or_plperl_present", "PL/Tcl or PL/Perl is present"),
    ),
    "CVE-2026-2004": (("postgres.intarray_extension_present", "intarray extension is installed"),),
    "CVE-2026-6637": (("postgres.refint_module_present", "refint module is present"),),
    "CVE-2016-8339": (
        (
            "redis.client_output_buffer_config_condition",
            "Selected identity can change client-output-buffer-limit with CONFIG SET",
        ),
    ),
    "CVE-2021-29477": (("redis.stralgo_command_allowed", "Selected identity may run STRALGO"),),
    "CVE-2021-29478": (("redis.copy_command_allowed", "Selected identity may run COPY"),),
    "CVE-2021-32625": (("redis.stralgo_command_allowed", "Selected identity may run STRALGO"),),
    "CVE-2023-36824": (
        ("redis.getkeys_or_acl_condition", "Selected identity can invoke COMMAND GETKEYS/GETKEYSANDFLAGS"),
    ),
    "CVE-2025-62507": (("redis.xackdel_command_allowed", "Selected identity may run XACKDEL"),),
    "CVE-2026-23479": (
        ("redis.blocked_client_flow_available", "Client eviction is enabled for the affected unblock race"),
    ),
    "CVE-2026-11800": (
        (
            "keycloak.jwt_authorization_grant_enabled",
            "Vulnerable JWT grant configuration is enabled for an allowed confidential client",
        ),
    ),
    "CVE-2026-2092": (("keycloak.saml_broker_configured", "SAML broker endpoint is configured"),),
    "CVE-2026-35397": (
        ("jupyter.root_dir_sibling_with_prefix_exists", "A sibling path sharing the configured root_dir prefix exists"),
    ),
    "CVE-2019-12430": (("gitlab.repository_download_feature_available", "Repository download feature is available"),),
    "CVE-2023-2825": (
        (
            "gitlab.public_nested_attachment_present",
            "Public attachment exists in a project nested at least five groups deep",
        ),
    ),
    "CVE-2020-13933": (("nexus.apache_shiro_in_use", "Affected Apache Shiro authentication path is in use"),),
    "CVE-2025-4922": (("nomad.acl_policy_lookup_in_use", "Affected ACL policy lookup is in use"),),
    "CVE-2026-56684": (("valkey.tls_enabled", "TLS is enabled"),),
    "CVE-2026-63639": (("valkey.restore_command_allowed", "Selected identity is allowed to run RESTORE"),),
    "CVE-2016-9877": (("rabbitmq.mqtt_plugin_enabled", "RabbitMQ MQTT plugin is enabled"),),
    "CVE-2026-2603": (
        ("keycloak.saml_identity_provider_disabled", "A SAML identity provider is configured but disabled"),
    ),
    "CVE-2024-7594": (
        ("vault.ssh_secrets_engine_enabled", "SSH secrets engine is enabled"),
        ("vault.valid_principals_unrestricted", "valid_principals and default_user are not set"),
    ),
    "CVE-2022-33891": (("spark.acls_enabled", "Spark ACLs and an authentication filter are enabled"),),
    "CVE-2021-25642": (("yarn.zk_configuration_store_used", "YARN CapacityScheduler uses ZKConfigurationStore"),),
    "CVE-2024-23897": (("jenkins.cli_endpoint_available", "Jenkins CLI endpoint is available"),),
}


def _component_requirement(entry: Mapping[str, Any], inventory: Mapping[str, Any]) -> dict[str, Any] | None:
    identity = entry.get("component")
    if not isinstance(identity, Mapping):
        return None
    rows = inventory.get("components")
    matches = (
        [
            row
            for row in rows
            if isinstance(row, Mapping)
            and all(row.get(key) == identity.get(key) for key in ("id", "kind", "parent_product"))
        ]
        if isinstance(rows, list)
        else []
    )
    if matches:
        states = {row.get("enabled") for row in matches}
        if states == {False} and entry["product"].startswith("jenkins_plugin_"):
            status = "not_met"
            reason = "component_observed_inactive"
        else:
            status = "met"
            reason = "component_observed_in_inventory"
    elif inventory.get("complete") is True:
        status = "not_met"
        reason = "component_absent_from_complete_inventory"
    else:
        status = "unknown"
        reason = str(inventory.get("reason") or "component_inventory_incomplete")
    return {
        "id": "component_present",
        "status": status,
        "reason": reason,
        "component": dict(identity),
        "source": inventory.get("source"),
        "scope": inventory.get("scope"),
    }


def _observation_requirement(key: str, label: str, payload: Mapping[str, Any], *, module: str) -> dict[str, Any]:
    observations = payload.get("cve_condition_observations")
    row = observations.get(key) if isinstance(observations, Mapping) else None
    observation: Mapping[str, Any] = row if isinstance(row, Mapping) else {}
    target_bound = (
        observation.get("module") == module
        and observation.get("host") == payload.get("host")
        and type(observation.get("port")) is int
        and type(payload.get("port")) is int
        and observation.get("port") == payload.get("port")
        and isinstance(observation.get("source"), str)
        and bool(observation.get("source"))
        and type(observation.get("value")) is bool
    )
    value = observation.get("value") if target_bound else None
    return {
        "id": key,
        "label": label,
        "status": "met" if value is True else "not_met" if value is False else "unknown",
        "reason": "read_only_observation" if target_bound else "condition_not_observed_with_target_bound_evidence",
        "source": observation.get("source") if target_bound else None,
        "scope": observation.get("scope") if target_bound else None,
    }


def _any_component_requirement(
    inventory: Mapping[str, Any], payload: Mapping[str, Any], *, module: str
) -> dict[str, Any]:
    components = inventory.get("components")
    if isinstance(components, list) and components:
        status = "met"
        reason = "plugin_observed_in_inventory"
    else:
        status = "unknown"
        reason = (
            "plugin_not_observed_in_returned_inventory"
            if inventory.get("complete") is True
            else str(inventory.get("reason") or "plugin_inventory_incomplete")
        )
    public_assets = _observation_requirement(
        "grafana.public_plugin_assets", "Public plugin assets are present", payload, module=module
    )
    if public_assets["status"] == "met":
        status = "met"
        reason = "public_plugin_assets_observed"
    return {
        "id": "grafana.installed_plugin_present",
        "label": "At least one Grafana plugin is installed",
        "status": status,
        "reason": reason,
        "source": public_assets["source"] if public_assets["status"] == "met" else inventory.get("source"),
        "scope": public_assets["scope"] if public_assets["status"] == "met" else inventory.get("scope"),
    }


def _applicability(
    entry: Mapping[str, Any],
    product: Mapping[str, Any],
    payload: Mapping[str, Any],
    inventory: Mapping[str, Any],
    *,
    module: str,
    version_status: str,
    credentials_verified: bool,
) -> dict[str, Any]:
    requirements: list[dict[str, Any]] = []
    component = _component_requirement(entry, inventory)
    if component is not None:
        requirements.append(component)
    if entry["id"] == "CVE-2021-43798":
        requirements.append(_any_component_requirement(inventory, payload, module=module))
    condition_requirements = _CONDITION_REQUIREMENTS.get(str(entry["id"]), ())
    if module == "ksc" and product.get("component_id"):
        if entry["id"] == "CVE-2026-88941":
            condition_requirements = (
                ("ksc.network_agent_windows_platform", "This Network Agent component runs on Windows"),
                (
                    "ksc.network_agent_patch_missing",
                    "The corrective module/patch is absent; build alone may be ambiguous",
                ),
                ("ksc.local_os_access", "Local access to this component's host is independently observed"),
            )
        elif entry["id"] == "CVE-2020-25045":
            server_installer = product.get("component_id") == "administration-server-installer"
            prefix = "ksc.server_installer" if server_installer else "ksc.web_console"
            execution_key = (
                "ksc.server_installer_execution_context"
                if server_installer
                else "ksc.web_console_installer_execution_context"
            )
            condition_requirements = (
                (prefix + "_windows_platform", "This installer is for Windows"),
                (execution_key, "This component's vulnerable installer is being used"),
                ("ksc.local_os_access", "Local access to this component's installation context is available"),
            )
        # A fact about the server or another managed machine must not grant or
        # exclude a condition on an independently versioned KSC component.
        observations = payload.get("cve_condition_observations")
        payload = {
            **payload,
            "cve_condition_observations": {
                key: value
                for key, value in observations.items()
                if isinstance(value, Mapping)
                and value.get("component_id") == product.get("component_id")
                and value.get("scope") == product.get("scope")
            }
            if isinstance(observations, Mapping)
            else {},
        }
    if entry["id"] == "CVE-2021-43798":
        condition_requirements = ()
    if product.get("product_key") == "valkey" and entry["id"] == "CVE-2025-49844":
        condition_requirements = (
            ("valkey.lua_script_command_allowed", "Selected identity may invoke EVAL or EVALSHA"),
        )
    requirements.extend(
        _observation_requirement(key, label, payload, module=module) for key, label in condition_requirements
    )
    if entry.get("advisory_scope") in {"local_component", "installer"}:
        # A KSC API account is not an operating-system foothold and does not
        # establish an installation context. Explicit conditions above own it.
        pass
    elif entry.get("privileges_required") == "L":
        if credentials_verified:
            access = "met"
            access_reason = "explicit_credentials_verified"
        elif payload.get("auth_required") is False:
            access = "unknown"
            access_reason = "anonymous_access_does_not_prove_low_privilege_identity"
        else:
            access = "unknown"
            access_reason = "low_privilege_access_not_confirmed"
        requirements.append({"id": "low_privilege_access", "status": access, "reason": access_reason})
    elif entry.get("privileges_required") == "H":
        permission = str(entry.get("required_permission") or "")
        permissions = payload.get("permissions")
        value = permissions.get(permission) if permission and isinstance(permissions, Mapping) else None
        status = (
            "met"
            if value is True or value == "allowed"
            else "not_met"
            if value is False or value == "denied"
            else "unknown"
        )
        permission_reason = "permission_observed" if status != "unknown" else "exact_permission_not_observed"
        # These two CVE-specific facts are exact permission decisions for the
        # selected Nexus identity, not generic product capabilities. Reuse the
        # already target-bound proof for the duplicate PR:H requirement. Other
        # conditions (for example feature flags) must never establish a grant.
        nexus_permission_conditions = {
            "CVE-2026-10748": ("nx-licensing-create", "nexus.nx_licensing_create_permission"),
            "CVE-2026-77124": ("nexus:script:*:run", "nexus.script_run_permission"),
        }
        exact = nexus_permission_conditions.get(str(entry["id"])) if module == "nexus" else None
        if exact is not None and permission == exact[0]:
            observed = next((item for item in requirements if item["id"] == exact[1]), None)
            if observed is not None and observed["status"] != "unknown":
                if status == "unknown":
                    status = observed["status"]
                    permission_reason = "exact_target_bound_permission_observation"
                elif status != observed["status"]:
                    # An older capability result and a later permission query
                    # can disagree. Neither confirms nor excludes the CVE.
                    status = "unknown"
                    permission_reason = "conflicting_permission_observations"
                    observed.update(status="unknown", reason=permission_reason)
        requirements.append(
            {
                "id": "required_privileged_permission",
                "permission": permission or None,
                "status": status,
                "reason": permission_reason,
            }
        )
    statuses = [item["status"] for item in requirements]
    if version_status == "outside_affected_range" or "not_met" in statuses:
        status = "not_applicable"
        reason = "version_outside_range" if version_status == "outside_affected_range" else "required_condition_not_met"
    elif version_status != "affected_range":
        status = "unknown"
        reason = "affected_version_not_confirmed"
    elif "unknown" in statuses:
        status = "unknown"
        reason = "one_or_more_required_conditions_unobserved"
    else:
        status = "conditions_met"
        reason = "version_and_observed_conditions_match"
    return {
        "status": status,
        "reason": reason,
        "basis": "component_version" if entry.get("component") else "product_version",
        "requirements": requirements,
        "vulnerability_confirmed": False,
    }


def assess_record(
    module: str,
    payload: Mapping[str, Any],
    *,
    entries: Sequence[Mapping[str, Any]],
    products: Sequence[Mapping[str, Any]],
    findings: list[dict[str, Any]],
    credentials_provided: bool,
) -> dict[str, Any]:
    """Assess all catalog entries for observed products without exploit probes."""
    from .cve import version_in_range

    inventory = component_inventory(module, payload)
    for component in inventory["components"]:
        matches = [
            e
            for e in entries
            if isinstance(e.get("component"), Mapping)
            and all(e["component"].get(k) == component.get(k) for k in ("id", "kind", "parent_product"))
        ]
        component["catalog_entries"] = len(matches)
        component["catalog_status"] = "mapped" if matches else "not_covered"
        if matches:
            component["product_key"] = matches[0]["product"]

    assessments: list[dict[str, Any]] = []
    assessed_component_keys: set[tuple[str, str, str]] = set()
    for product in products:
        for entry in entries:
            if entry["product"] != product["product_key"]:
                continue
            version = product.get("version")
            matched = [version_in_range(str(version), r) for r in entry["affected"]] if version else [None]
            version_status = (
                "affected_range" if True in matched else "unknown" if None in matched else "outside_affected_range"
            )
            if version_status == "outside_affected_range" and entry.get("version_coverage") == "reviewed_releases_only":
                known_fixed = any(version_in_range(str(version), r) is True for r in entry.get("known_unaffected", []))
                if not known_fixed:
                    version_status = "unknown"
            applicability = _applicability(
                entry,
                product,
                payload,
                inventory,
                module=module,
                version_status=version_status,
                credentials_verified=credentials_provided,
            )
            verification = {
                "status": "not_checked",
                "reason": "read_only_applicability_only_no_exploitation_probe",
                "checker": "catalog_applicability",
                "evidence": [],
            }
            assessment = (
                "not_applicable"
                if applicability["status"] == "not_applicable"
                else "applicability_unknown"
                if applicability["status"] == "unknown"
                else "version_candidate"
            )
            row = {
                "id": entry["id"],
                "product": product["product_key"],
                "detected_version": version,
                "version_status": version_status,
                "assessment": assessment,
                "applicability": applicability,
                "verification": verification,
                **({"advisory_scope": entry["advisory_scope"]} if entry.get("advisory_scope") else {}),
                **(
                    {k: product[k] for k in ("component_id", "component_kind", "parent_product", "scope")}
                    if product.get("component_id")
                    else {}
                ),
            }
            assessments.append(row)
            if entry.get("component"):
                component = entry["component"]
                assessed_component_keys.add((entry["product"], component["parent_product"], component["id"]))
            finding = next(
                (
                    f
                    for f in findings
                    if f["product"] == entry["product"]
                    and f["id"] == entry["id"]
                    and f.get("scope") == product.get("scope")
                    and f.get("detected_version") in (None, product.get("version"))
                ),
                None,
            )
            if finding is not None:
                finding.update({k: row[k] for k in ("assessment", "version_status", "applicability", "verification")})

    # A complete inventory can positively exclude a plugin-specific CVE. When
    # the list is partial/denied, retain an explicit unknown instead of turning
    # a missing row into a false negative.
    parent_products = {str(item["product_key"]) for item in products}
    for entry in entries:
        identity = entry.get("component")
        if not isinstance(identity, Mapping) or identity.get("parent_product") not in parent_products:
            continue
        key = (str(entry["product"]), str(identity["parent_product"]), str(identity["id"]))
        if key in assessed_component_keys:
            continue
        matching_components = [
            c
            for c in inventory["components"]
            if (str(c.get("product_key") or ""), str(c.get("parent_product") or ""), str(c.get("id") or "")) == key
        ]
        present = bool(matching_components)
        inactive = bool(matching_components) and all(c.get("enabled") is False for c in matching_components)
        excluded = inactive and entry["product"].startswith("jenkins_plugin_")
        complete_absence = not present and inventory.get("complete") is True
        version_status = "unknown"
        applicability = {
            "status": "not_applicable" if excluded or complete_absence else "unknown",
            "reason": (
                "component_observed_inactive"
                if excluded
                else "component_absent_from_complete_inventory"
                if complete_absence
                else inventory.get("reason")
            ),
            "basis": "component_version",
            "requirements": [
                {
                    "id": "component_present",
                    "status": "not_met" if excluded or complete_absence else "met" if present else "unknown",
                    "reason": (
                        "component_observed_inactive"
                        if excluded
                        else "component_absent_from_complete_inventory"
                        if complete_absence
                        else "component_observed"
                        if present
                        else inventory.get("reason")
                    ),
                    "component": dict(identity),
                    "source": inventory.get("source"),
                    "scope": inventory.get("scope"),
                }
            ],
            "vulnerability_confirmed": False,
        }
        assessments.append(
            {
                "id": entry["id"],
                "product": entry["product"],
                "component_id": identity["id"],
                "component_kind": identity["kind"],
                "parent_product": identity["parent_product"],
                "detected_version": None,
                "version_status": version_status,
                "assessment": "not_applicable" if excluded or complete_absence else "applicability_unknown",
                "applicability": applicability,
                "verification": {
                    "status": "not_checked",
                    "reason": "component_presence_only_no_exploitation_probe",
                    "checker": "catalog_applicability",
                    "evidence": [],
                },
            }
        )

    findings[:] = [item for item in findings if item.get("assessment") != "not_applicable"]
    return {"component_inventory": inventory, "assessments": assessments}


__all__ = ["assess_record"]
