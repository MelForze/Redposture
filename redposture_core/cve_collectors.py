"""Module-owned HTTP CVE collectors using the selected lifecycle transport."""

from __future__ import annotations

import ipaddress
import json
import re
import time
import xml.etree.ElementTree as ElementTree
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any, Literal, cast
from urllib.parse import quote, urlsplit

from .clients.http_api import (
    HttpResponse,
    build_http_target_url,
    current_http_target_binding,
    http_target_context,
    infer_http_base_path,
)
from .clients.http_session import HttpSessionPool


@contextmanager
def _grafana_transport(state: Any) -> Iterator[None]:
    from .modules.grafana import actions

    missing = object()
    previous = getattr(actions._THREAD_LOCAL_HTTP, "state", missing)
    actions._activate_grafana_transport(state)
    try:
        yield
    finally:
        if previous is missing:
            del actions._THREAD_LOCAL_HTTP.state
        else:
            actions._THREAD_LOCAL_HTTP.state = previous


def _grafana_setting_bool(value: Any) -> bool | None:
    if type(value) is bool:
        return value
    if isinstance(value, str):
        normalized = value.strip().casefold()
        if normalized == "true":
            return True
        if normalized == "false":
            return False
    return None


def _grafana_sync_ttl_positive(value: Any) -> bool | None:
    if type(value) is int:
        return value > 0
    if isinstance(value, str):
        normalized = value.strip()
        if normalized.isdecimal():
            return int(normalized) > 0
    return None


def _grafana_external_auth_identity_seen(users: Any) -> bool:
    if not isinstance(users, list):
        return False
    for user in users:
        if not isinstance(user, dict) or user.get("isDisabled") is not False:
            continue
        labels = user.get("authLabels")
        if isinstance(labels, list) and any(
            isinstance(label, str) and label.strip().casefold() in {"ldap", "oauth"} for label in labels
        ):
            return True
    return False


def collect_grafana_cves(ctx: Any, record: Any) -> dict[str, Any]:
    from .modules.grafana import actions

    payload = record.to_dict()
    if payload.get("is_grafana") is not True or payload.get("surface") == "ui":
        return {}
    state = ctx.lifecycle_state
    pool = getattr(state, "http", None)
    if not isinstance(pool, HttpSessionPool) or getattr(state, "scheme", None) not in {"http", "https"}:
        return {"cve_check_error_detail": "confirmed Grafana lifecycle transport unavailable"}
    deadline = time.monotonic() + float(getattr(ctx.args, "timeout", 5.0))
    with (
        http_target_context(ctx.target, route_state=state, api_prefixes=("/api", "/apis", "/login")),
        _grafana_transport(state),
    ):

        def request(
            method: str,
            path: str,
            timeout: float,
            *,
            inventory: bool = False,
            response_size_cap: int | None = None,
        ) -> HttpResponse:
            url = build_http_target_url(
                state.host or ctx.host,
                state.port or ctx.port,
                path,
                default_scheme=state.scheme,
                override_bound_scheme=True,
            )
            headers = {"Accept": "application/json"} if inventory else {}
            if inventory and getattr(ctx.credential, "source", "anonymous") != "anonymous" and state.auth_header:
                headers = actions._grafana_request_headers({"Authorization": state.auth_header, **headers}, url)
            return pool.request_once(
                method,
                url,
                headers=headers,
                timeout=timeout,
                response_size_cap=response_size_cap or (1024 * 1024 if inventory else 64 * 1024),
            )

        def renderer_version_url(configured: Any) -> str | None:
            """Accept only a renderer URL on this selected target's exact origin."""
            if not isinstance(configured, str) or not configured.strip():
                return None
            if any(ord(character) < 32 or ord(character) == 127 or character.isspace() for character in configured):
                return None
            try:
                parsed = urlsplit(configured.strip())
                selected_scheme = str(state.scheme).lower()
                selected_host = str(state.host or ctx.host).lower().rstrip(".")
                selected_port = int(state.port or ctx.port)
                configured_port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
                configured_host = str(parsed.hostname or "").lower().rstrip(".")
            except (TypeError, ValueError):
                return None
            path = parsed.path
            binding = current_http_target_binding()
            selected_base_path = str(getattr(binding, "base_path", "") or "").rstrip("/")
            configured_base_path = path.rsplit("/", 1)[0].rstrip("/")
            if (
                parsed.scheme.lower() != selected_scheme
                or configured_host != selected_host
                or configured_port != selected_port
                or parsed.username is not None
                or parsed.password is not None
                or parsed.query
                or parsed.fragment
                or not path
                or path.endswith("/")
                or any(segment in {".", ".."} for segment in path.split("/"))
                or path.rsplit("/", 1)[-1] != "render"
                or configured_base_path != selected_base_path
                or "%" in path
                or "\\" in path
            ):
                return None
            return parsed._replace(path=f"{path}/version").geturl()

        inventory: dict[str, Any] = {
            "status": "unavailable",
            "components": [],
            "scope": "visible_to_selected_organization_and_role",
            "source": "/api/plugins",
        }
        try:
            response = request("GET", "/api/plugins", max(0.001, deadline - time.monotonic()), inventory=True)
            if response.status in {401, 403} and not response.error and not response.truncated:
                inventory["status"] = "denied"
            elif response.status == 200 and not response.error and not response.truncated and not response.redirected:
                rows = response.json()
                if isinstance(rows, list):
                    valid = [r for r in rows if isinstance(r, dict) and isinstance(r.get("id"), str) and r["id"]]
                    inventory.update(status="complete" if len(valid) == len(rows) else "partial", components=valid)
            else:
                inventory["error_detail"] = response.error or f"HTTP {response.status}; truncated={response.truncated}"
        except (OSError, ValueError) as exc:
            inventory["error_detail"] = str(exc)
        observations: dict[str, Any] = {}
        # Grafana's API group/version discovery returns resource metadata only;
        # unlike a dashboard list request it cannot expose dashboard contents.
        # The vulnerable advisory names these alpha API versions explicitly.
        try:
            response = request(
                "GET",
                "/apis/dashboard.grafana.app/v0alpha1/",
                max(0.001, deadline - time.monotonic()),
                inventory=True,
                response_size_cap=64 * 1024,
            )
            if response.status == 200 and not response.error and not response.truncated and not response.redirected:
                discovery = response.json()
                if (
                    isinstance(discovery, dict)
                    and discovery.get("kind") == "APIResourceList"
                    and discovery.get("groupVersion") == "dashboard.grafana.app/v0alpha1"
                    and isinstance(discovery.get("resources"), list)
                    and any(
                        isinstance(resource, dict)
                        and resource.get("name") == "dashboards"
                        and resource.get("kind") == "Dashboard"
                        for resource in discovery["resources"]
                    )
                ):
                    observations["grafana.dashboard_api_enabled"] = {
                        "value": True,
                        "source": "/apis/dashboard.grafana.app/v0alpha1/ APIResourceList",
                        "module": "grafana",
                        "host": str(ctx.host),
                        "port": int(ctx.port),
                        "scope": "selected_endpoint",
                    }
        except (OSError, ValueError):
            # A denied, unavailable, malformed or truncated discovery response
            # cannot establish absence, so the applicability condition stays unknown.
            pass

        # Ordinary, public component metadata only. No path traversal or file
        # read probe belongs in the applicability-only --enum-cve mode.
        try:
            response = request("GET", "/public/plugins/alertlist/plugin.json", max(0.001, deadline - time.monotonic()))
            if response.status == 200 and not response.error and not response.truncated and not response.redirected:
                plugin = response.json()
                if isinstance(plugin, dict) and plugin.get("id") == "alertlist" and plugin.get("type") == "panel":
                    observations["grafana.public_plugin_assets"] = {
                        "value": True,
                        "source": "/public/plugins/alertlist/plugin.json",
                        "module": "grafana",
                        "host": str(ctx.host),
                        "port": int(ctx.port),
                        "scope": "selected_endpoint",
                    }
        except (OSError, ValueError):
            pass

        credential = getattr(ctx, "credential", None)
        authorization = str(getattr(state, "auth_header", "") or "")
        verified_basic = (
            str(getattr(credential, "source", "anonymous")) in {"provided", "default"}
            and isinstance(getattr(credential, "username", None), str)
            and bool(getattr(credential, "username", "").strip())
            and getattr(credential, "password", None) is not None
            and authorization.startswith("Basic ")
            and (payload.get("provided_credentials_ok") is True or payload.get("default_credentials") is True)
            and actions._grafana_header_context() is None
        )
        if verified_basic:
            try:
                response = request(
                    "GET",
                    "/api/admin/settings",
                    max(0.001, deadline - time.monotonic()),
                    inventory=True,
                )
                if response.status == 200 and not response.error and not response.truncated and not response.redirected:
                    settings = response.json()
                    if isinstance(settings, dict):
                        auth_proxy = settings.get("auth.proxy")
                        auth_jwt = settings.get("auth.jwt")
                        feature_toggles = settings.get("feature_toggles")
                        target = {
                            "module": "grafana",
                            "host": str(ctx.host),
                            "port": int(ctx.port),
                            "scope": "selected_server",
                            "source": "GET /api/admin/settings auth.proxy",
                        }
                        if isinstance(auth_proxy, dict):
                            enabled = _grafana_setting_bool(auth_proxy.get("enabled"))
                            sync_ttl_positive = _grafana_sync_ttl_positive(auth_proxy.get("sync_ttl"))
                            if enabled is not None:
                                observations["grafana.auth_proxy_enabled"] = {"value": enabled, **target}
                            if sync_ttl_positive is not None:
                                observations["grafana.identity_cache_enabled"] = {
                                    "value": sync_ttl_positive,
                                    **target,
                                }
                        if isinstance(auth_jwt, dict):
                            url_login = _grafana_setting_bool(auth_jwt.get("url_login"))
                            if url_login is not None:
                                observations["grafana.url_login_enabled"] = {
                                    "value": url_login,
                                    "module": "grafana",
                                    "host": str(ctx.host),
                                    "port": int(ctx.port),
                                    "scope": "selected_server",
                                    "source": "GET /api/admin/settings auth.jwt.url_login",
                                }
                        if isinstance(feature_toggles, dict):
                            for setting, observation_key in (
                                ("sqlExpressions", "grafana.sql_expressions_enabled"),
                                ("enableSCIM", "grafana.scim_feature_enabled"),
                            ):
                                enabled = _grafana_setting_bool(feature_toggles.get(setting))
                                if enabled is not None:
                                    observations[observation_key] = {
                                        "value": enabled,
                                        "module": "grafana",
                                        "host": str(ctx.host),
                                        "port": int(ctx.port),
                                        "scope": "selected_server",
                                        "source": f"GET /api/admin/settings feature_toggles.{setting}",
                                    }
                        # The renderer's source wires GET /render/version as an
                        # unauthenticated metadata handler (unlike /render). Only
                        # probe when Grafana's explicit server_url resolves to
                        # this selected origin; never send Grafana or renderer
                        # credentials and never follow redirects.
                        rendering = settings.get("rendering")
                        renderer_url = renderer_version_url(
                            rendering.get("server_url") if isinstance(rendering, dict) else None
                        )
                        if renderer_url is not None:
                            renderer_response = pool.request_once(
                                "GET",
                                renderer_url,
                                headers={"Accept": "application/json"},
                                timeout=max(0.001, deadline - time.monotonic()),
                                response_size_cap=4096,
                            )
                            content_type = next(
                                (
                                    value.split(";", 1)[0].strip().lower()
                                    for key, value in renderer_response.headers.items()
                                    if key.lower() == "content-type"
                                ),
                                "",
                            )
                            if (
                                renderer_response.status == 200
                                and not renderer_response.error
                                and not renderer_response.truncated
                                and not renderer_response.redirected
                                and renderer_response.request_url == renderer_url
                                and renderer_response.final_url == renderer_url
                                and content_type == "application/json"
                            ):
                                try:
                                    renderer_payload = renderer_response.json()
                                except (TypeError, ValueError):
                                    renderer_payload = None
                                if (
                                    isinstance(renderer_payload, dict)
                                    and isinstance(renderer_payload.get("version"), str)
                                    and re.fullmatch(
                                        r"v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?",
                                        renderer_payload["version"],
                                    )
                                    and inventory.get("status") == "complete"
                                    and any(
                                        isinstance(component, dict)
                                        and component.get("id") == "grafana-image-renderer"
                                        and isinstance(component.get("info"), dict)
                                        and component["info"].get("version") == renderer_payload["version"]
                                        for component in inventory.get("components", [])
                                    )
                                ):
                                    observations["grafana.renderer_reachable"] = {
                                        "value": True,
                                        "module": "grafana",
                                        "host": str(ctx.host),
                                        "port": int(ctx.port),
                                        "scope": "selected_grafana_renderer_component_same_origin_route_and_version",
                                        "source": "GET /api/admin/settings rendering.server_url plus same-origin /render/version; version matched complete /api/plugins inventory",
                                    }
                        auth_scim = settings.get("auth.scim")
                        if isinstance(auth_scim, dict):
                            user_sync_enabled = _grafana_setting_bool(auth_scim.get("user_sync_enabled"))
                            if user_sync_enabled is not None:
                                observations["grafana.scim_user_sync_enabled"] = {
                                    "value": user_sync_enabled,
                                    "module": "grafana",
                                    "host": str(ctx.host),
                                    "port": int(ctx.port),
                                    "scope": "selected_server",
                                    "source": "GET /api/admin/settings auth.scim.user_sync_enabled",
                                }
                        # Grafana documents this user listing as Basic-authenticated
                        # and server-admin-only. Keep only the positive external-auth
                        # fact; never retain user names, emails or the response body.
                        users_response = request(
                            "GET",
                            "/api/users?perpage=1000&page=1",
                            max(0.001, deadline - time.monotonic()),
                            inventory=True,
                            response_size_cap=1024 * 1024,
                        )
                        if (
                            users_response.status == 200
                            and not users_response.error
                            and not users_response.truncated
                            and not users_response.redirected
                            and _grafana_external_auth_identity_seen(users_response.json())
                        ):
                            observations["grafana.ldap_or_oauth_identity_present"] = {
                                "value": True,
                                "module": "grafana",
                                "host": str(ctx.host),
                                "port": int(ctx.port),
                                "scope": "selected_server",
                                "source": "GET /api/users?perpage=1000&page=1 authLabels",
                            }
            except (OSError, ValueError):
                # Admin settings are intentionally best-effort. Non-admin
                # identities, tokens, malformed bodies and API failures leave
                # these applicability conditions unknown.
                pass
    return {"cve_plugin_inventory": inventory, "cve_condition_observations": observations}


def collect_airflow_cves(ctx: Any, record: Any) -> dict[str, Any]:
    """Read exact known example DAGs; invisible DAGs are never treated as absent."""
    from .modules.airflow import actions

    payload = record.to_dict()
    if payload.get("is_airflow") is not True:
        return {}
    generation = str(payload.get("api_generation") or "")
    if generation not in {"v1", "v2"} or actions._header_context() is not None:
        return {}

    credential = getattr(ctx, "credential", None)
    username = getattr(credential, "username", None)
    password = getattr(credential, "password", None)
    has_selected_credentials = username is not None or password is not None
    if has_selected_credentials:
        if (
            getattr(credential, "source", None) not in {"provided", "default"}
            or not isinstance(username, str)
            or not username
            or password is None
            or not (payload.get("provided_credentials_ok") is True or payload.get("default_credentials") is True)
            or payload.get("credential_proof_surface") not in {None, "api"}
        ):
            return {}
        if generation == "v2":
            state = getattr(ctx, "lifecycle_state", None)
            tokens = getattr(state, "bearer_tokens", None)
            token = tokens.get((username, str(password))) if isinstance(tokens, dict) else None
            if not isinstance(token, str) or not token:
                return {}
            client = actions._client_for(ctx, bearer_token=token)
        else:
            client = actions._client_for(ctx, basic_user=username, basic_password=str(password))
        authed = True
        scope = "selected_verified_api_identity"
    elif payload.get("auth_required") is False:
        client = actions._client_for(ctx)
        authed = False
        scope = "confirmed_anonymous_api_access"
    else:
        return {}

    timeout = float(getattr(getattr(ctx, "args", None), "timeout", 5.0) or 5.0)
    if timeout <= 0:
        timeout = 5.0
    facts: dict[str, Any] = {}
    checks = (
        ("example_trigger_target_dag", "airflow.cve_2020_11978_example_dag_present"),
        ("example_passing_params_via_test_command", "airflow.example_dags_present"),
        ("read_dataset_event_from_classic", "airflow.cve_2024_45498_example_dag_present"),
    )
    for dag_id, condition in checks:
        path = f"/api/{generation}/dags/{quote(dag_id, safe='')}"
        response = client.get(
            path,
            authed=authed,
            response_size_cap=64 * 1024,
            timeout=timeout,
        )
        if response.http_status != 200 or response.transport_error or response.truncated or response.redirect_history:
            # 403/404 and partial visibility are inconclusive, never evidence
            # that the example DAG is absent from the installation.
            continue
        body = response.json()
        if not isinstance(body, dict) or body.get("dag_id") != dag_id:
            continue
        facts[condition] = {
            "value": True,
            "source": path,
            "module": "airflow",
            "host": str(ctx.host),
            "port": int(ctx.port),
            "scope": scope,
        }
    return {"cve_condition_observations": facts} if facts else {}


def collect_jenkins_cves(ctx: Any, record: Any) -> dict[str, Any]:
    """Read only the active security-realm type from Jenkins' bounded config."""
    from .http_headers import http_auth_header_context
    from .modules.jenkins import actions
    from .modules.jenkins.actions import JenkinsLifecycleState

    payload = record.to_dict()
    credential = getattr(ctx, "credential", None)
    username = getattr(credential, "username", None)
    password = getattr(credential, "password", None)
    if (
        payload.get("is_jenkins") is not True
        or not bool(getattr(getattr(ctx, "args", None), "enum_cve", False))
        or payload.get("provided_credentials_ok") is not True
        or getattr(credential, "source", None) not in {"provided", "default", "api_token"}
        or not isinstance(username, str)
        or not username
        or password is None
        or http_auth_header_context({"Authorization": actions._basic(username, str(password))}).custom_header_names
    ):
        return {}

    state = getattr(ctx, "lifecycle_state", None)
    pool = getattr(state, "http", None)
    if not isinstance(state, JenkinsLifecycleState) or not isinstance(pool, HttpSessionPool):
        return {}

    observations: dict[str, Any] = {}
    # Jenkins' global config can contain encrypted credentials and tokens.
    # It is fetched only for a positively verified selected identity, and the
    # raw document is parsed in memory then discarded. A bounded/truncated,
    # redirected, denied, or malformed document cannot prove a negative.
    try:
        with http_target_context(
            ctx.target,
            route_state=state,
            api_prefixes=("/config.xml", "/cli"),
        ):
            client = actions._client(ctx)
            selected_scheme = current_http_target_binding().scheme
            default_scheme = selected_scheme or ("https" if int(ctx.port) in {443, 8443} else "http")
            url = build_http_target_url(
                str(ctx.host),
                int(ctx.port),
                "/config.xml",
                default_scheme=default_scheme,
                override_bound_scheme=True,
            )
            response = client.get(
                url,
                headers={
                    "Accept": "application/xml,text/xml;q=0.9",
                    "Authorization": actions._basic(username, str(password)),
                },
                timeout=max(0.05, float(getattr(ctx.args, "timeout", 5.0) or 5.0)),
            )
    except (OSError, ValueError, TimeoutError):
        response = None

    value: bool | None = None
    source = "GET /config.xml"
    config_complete = bool(
        response is not None
        and response.status == 200
        and not response.error
        and not response.truncated
        and not response.redirect_history
        and response.request_url in {None, url}
        and response.final_url in {None, url}
        and response.body
        and b"<!DOCTYPE" not in response.body.upper()
        and b"<!ENTITY" not in response.body.upper()
    )
    if config_complete and response is not None:
        try:
            root = ElementTree.fromstring(response.body)
        except (ElementTree.ParseError, ValueError):
            root = None
        if root is not None:

            def child_text(name: str) -> str | None:
                for element in root.iter():
                    if element.tag.rsplit("}", 1)[-1] == name:
                        return element.text.strip().casefold() if isinstance(element.text, str) else None
                return None

            use_security = child_text("useSecurity")
            security_realm = next(
                (element for element in root.iter() if element.tag.rsplit("}", 1)[-1] == "securityRealm"),
                None,
            )
            if use_security == "false":
                value = False
                source += " useSecurity=false"
            elif use_security == "true" and security_realm is not None:
                class_name = security_realm.attrib.get("class")
                if isinstance(class_name, str) and class_name:
                    value = class_name == "org.jenkinsci.plugins.Wso2IdSecurityRealm"
                    source += " securityRealm.class"
    if value is not None:
        observations["jenkins.wso2_security_realm_active"] = {
            "value": value,
            "source": source,
            "module": "jenkins",
            "host": str(ctx.host),
            "port": int(ctx.port),
            "scope": "selected_jenkins_controller",
        }

    # CVE-2024-23897 uses the HTTP CLI endpoint. A plain GET is read-only: it
    # does not start a CLI protocol session or submit a command. Record only a
    # positive result when Jenkins returns its identifiable CLI page; denied,
    # missing, redirected, or incomplete responses remain unknown because a
    # proxy may be hiding the endpoint.
    try:
        with http_target_context(
            ctx.target,
            route_state=state,
            api_prefixes=("/cli",),
        ):
            cli_url = build_http_target_url(
                str(ctx.host),
                int(ctx.port),
                "/cli",
                default_scheme=default_scheme,
                override_bound_scheme=True,
            )
            cli_response = client.get(
                cli_url,
                headers={
                    "Accept": "text/html,application/xhtml+xml;q=0.9",
                    "Authorization": actions._basic(username, str(password)),
                },
                timeout=max(0.05, float(getattr(ctx.args, "timeout", 5.0) or 5.0)),
            )
        if (
            cli_response.status == 200
            and not cli_response.error
            and not cli_response.truncated
            and not cli_response.redirect_history
            and cli_response.request_url in {None, cli_url}
            and cli_response.final_url in {None, cli_url}
            and b"jenkins cli" in cli_response.body.lower()
        ):
            observations["jenkins.cli_endpoint_available"] = {
                "value": True,
                "source": "GET /cli (Jenkins CLI page)",
                "module": "jenkins",
                "host": str(ctx.host),
                "port": int(ctx.port),
                "scope": "selected_jenkins_controller",
            }
    except (OSError, ValueError, TimeoutError):
        pass

    # A complete plugin inventory is conclusive for plugin presence and can
    # avoid reading job/build APIs when the Allure publisher cannot apply.
    # Partial or unavailable inventories never suppress the positive reader.
    from .cve_components import component_inventory

    plugin_inventory = component_inventory("jenkins", payload)
    if plugin_inventory.get("complete") is True:
        allure_rows = [
            component
            for component in plugin_inventory.get("components", [])
            if component.get("id") == "allure-jenkins-plugin"
        ]
        if not allure_rows or all(component.get("enabled") is False for component in allure_rows):
            return {"cve_condition_observations": observations} if observations else {}

    # CVE-2026-84669 requires both a build that actually published an Allure
    # report and Item/Read on that same job. Jenkins' Run API is protected by
    # the owning item's Item/Read permission (see Jenkins developer security
    # documentation); a successful response is therefore a direct,
    # identity-bound permission observation. The Allure plugin adds its
    # AllureReportBuildAction only after successful report generation. We
    # deliberately emit the two facts together, scoped to the same job/build.
    # Neither a missing action nor a partial job inventory proves absence.
    try:
        base_parts = urlsplit(str(payload.get("api_endpoint") or ""))
        target_host = str(ctx.host).strip("[]").casefold()
        base_port = base_parts.port or (443 if base_parts.scheme == "https" else 80)
        if (
            base_parts.scheme not in {"http", "https"}
            or base_parts.hostname is None
            or base_parts.hostname.strip("[]").casefold() != target_host
            or base_port != int(ctx.port)
            or base_parts.username is not None
            or base_parts.password is not None
            or base_parts.query
            or base_parts.fragment
        ):
            return {"cve_condition_observations": observations} if observations else {}
        base_path = base_parts.path.rstrip("/")

        def target_url(path: str, *, prefixes: tuple[str, ...]) -> str:
            with http_target_context(ctx.target, route_state=state, api_prefixes=prefixes):
                return build_http_target_url(
                    str(ctx.host),
                    int(ctx.port),
                    path,
                    default_scheme=default_scheme,
                    override_bound_scheme=True,
                )

        root_api = target_url("/api/json?tree=jobs[name,lastBuild[number]]{0,20}", prefixes=("/api", "/job"))

        def exact_response(response: HttpResponse, expected_url: str) -> bool:
            return bool(
                response.status == 200
                and not response.error
                and not response.truncated
                and not response.redirect_history
                and response.request_url in {None, expected_url}
                and response.final_url in {None, expected_url}
            )

        cve_timeout = max(0.05, float(getattr(ctx.args, "timeout", 5.0) or 5.0))
        cve_deadline = time.monotonic() + min(20.0, max(cve_timeout, cve_timeout * 4))

        def remaining_timeout() -> float | None:
            remaining = cve_deadline - time.monotonic()
            return min(cve_timeout, remaining) if remaining > 0 else None

        def job_path(job_name: str) -> str | None:
            parts = job_name.split("/")
            if not parts or any(not part or part in {".", ".."} for part in parts):
                return None
            return "".join("/job/" + quote(part, safe="") for part in parts)

        build_candidates: list[tuple[str, int]] = []
        supplied_builds = payload.get("builds")
        supplied_jobs = payload.get("jobs")
        selected_build_scope = bool(getattr(ctx.args, "show_builds", False)) and isinstance(supplied_builds, list)
        if isinstance(supplied_builds, list) and supplied_builds:
            per_job_limit = getattr(ctx.args, "show_builds", False)
            per_job_limit = per_job_limit if type(per_job_limit) is int else 1
            counts: dict[str, int] = {}
            seen_builds: set[tuple[str, int]] = set()
            for item in supplied_builds:
                if not isinstance(item, dict):
                    continue
                name, number = item.get("job"), item.get("number")
                if not isinstance(name, str) or not name or type(number) is not int or number < 1:
                    continue
                key = (name, number)
                if key in seen_builds or counts.get(name, 0) >= per_job_limit:
                    continue
                seen_builds.add(key)
                counts[name] = counts.get(name, 0) + 1
                build_candidates.append(key)
                if len(build_candidates) >= 200:
                    break
        elif not selected_build_scope:
            job_rows: list[dict[str, Any]] = []
            if isinstance(supplied_jobs, list) and supplied_jobs:
                for item in supplied_jobs[:200]:
                    if isinstance(item, dict) and isinstance(item.get("name"), str) and item["name"]:
                        job_rows.append(item)
            if not job_rows and not selected_build_scope:
                request_timeout = remaining_timeout()
                if request_timeout is None:
                    jobs_response = None
                else:
                    with http_target_context(
                        ctx.target,
                        route_state=state,
                        api_prefixes=("/api", "/job"),
                    ):
                        jobs_response = client.get(
                            root_api,
                            headers={
                                "Accept": "application/json",
                                "Authorization": actions._basic(username, str(password)),
                            },
                            timeout=request_timeout,
                        )
                if jobs_response is not None and exact_response(jobs_response, root_api):
                    try:
                        jobs_data = jobs_response.json()
                    except (ValueError, UnicodeError):
                        jobs_data = None
                    rows = jobs_data.get("jobs") if isinstance(jobs_data, dict) else None
                    if isinstance(rows, list):
                        job_rows = [
                            item for item in rows[:20] if isinstance(item, dict) and isinstance(item.get("name"), str)
                        ]
            requested_limit = getattr(ctx.args, "show_jobs", False)
            job_limit = min(200, requested_limit) if type(requested_limit) is int else 20
            for item in job_rows[:job_limit]:
                name = item["name"]
                last_build = item.get("lastBuild")
                number = last_build.get("number") if isinstance(last_build, dict) else None
                if type(number) is int and number > 0:
                    build_candidates.append((name, number))
                    continue
                path = job_path(name)
                if path is None:
                    continue
                detail_url = target_url(path + "/api/json?tree=name,lastBuild[number]", prefixes=("/api", "/job"))
                request_timeout = remaining_timeout()
                if request_timeout is None:
                    break
                with http_target_context(ctx.target, route_state=state, api_prefixes=("/job",)):
                    detail = client.get(
                        detail_url,
                        headers={
                            "Accept": "application/json",
                            "Authorization": actions._basic(username, str(password)),
                        },
                        timeout=request_timeout,
                    )
                if not exact_response(detail, detail_url):
                    continue
                try:
                    detail_data = detail.json()
                except (ValueError, UnicodeError):
                    continue
                last = detail_data.get("lastBuild") if isinstance(detail_data, dict) else None
                number = last.get("number") if isinstance(last, dict) else None
                if (
                    isinstance(detail_data, dict)
                    and detail_data.get("name") == name
                    and type(number) is int
                    and number > 0
                ):
                    build_candidates.append((name, number))

        for name, number in build_candidates:
            request_timeout = remaining_timeout()
            if request_timeout is None:
                break
            path = job_path(name)
            if path is None:
                continue
            build_url = target_url(
                path + f"/{number}/api/json?tree=number,url,actions[_class]", prefixes=("/api", "/job")
            )
            with http_target_context(ctx.target, route_state=state, api_prefixes=("/job",)):
                build_response = client.get(
                    build_url,
                    headers={"Accept": "application/json", "Authorization": actions._basic(username, str(password))},
                    timeout=request_timeout,
                )
            if not exact_response(build_response, build_url):
                continue
            try:
                build_data = build_response.json()
            except (ValueError, UnicodeError):
                continue
            if (
                not isinstance(build_data, dict)
                or type(build_data.get("number")) is not int
                or build_data["number"] != number
            ):
                continue
            expected_build_url = target_url(path + f"/{number}/", prefixes=("/api", "/job"))
            if build_data.get("url") != expected_build_url:
                continue
            actions_list = build_data.get("actions")
            if not isinstance(actions_list, list) or any(not isinstance(action, dict) for action in actions_list):
                continue
            allure_classes = {"org.allurereport.jenkins.AllureReportBuildAction"}
            if any(action.get("_class") in allure_classes for action in actions_list):
                scope = f"selected_identity_job:{name}:build:{number}"
                observations["jenkins.allure_report_published"] = {
                    "value": True,
                    "source": "GET " + base_path + path + f"/{number}/api/json actions[_class]",
                    "module": "jenkins",
                    "host": str(ctx.host),
                    "port": int(ctx.port),
                    "scope": scope,
                }
                observations["jenkins.item_read_permission"] = {
                    "value": True,
                    "source": "GET "
                    + base_path
                    + path
                    + f"/{number}/api/json (selected identity; Run API requires Item/Read)",
                    "module": "jenkins",
                    "host": str(ctx.host),
                    "port": int(ctx.port),
                    "scope": scope,
                }
                break
    except (OSError, ValueError, TimeoutError):
        pass

    return {"cve_condition_observations": observations} if observations else {}


def collect_minio_cves(ctx: Any, record: Any) -> dict[str, Any]:
    payload = record.to_dict()
    if payload.get("is_minio") is not True or payload.get("surface") == "ui":
        return {}
    # Admin info has already been read by the capability stage using the exact
    # selected client. Reuse its typed facts; never query bootstrap disclosure.
    return {"cve_condition_observations": dict(payload.get("cve_condition_observations") or {})}


def collect_harbor_cves(ctx: Any, record: Any) -> dict[str, Any]:
    """Read Harbor's admin-only configuration and retain two typed CVE facts."""
    from .modules.registry import actions

    payload = record.to_dict()
    if (
        payload.get("is_harbor") is not True
        or payload.get("is_registry") is not True
        or not bool(getattr(ctx.args, "enum_cve", False))
        or payload.get("provided_credentials_ok") is not True
    ):
        return {}

    credential = getattr(ctx, "credential", None)
    if getattr(credential, "source", None) not in {"provided", "default"}:
        return {}
    username = getattr(credential, "username", None)
    password = getattr(credential, "password", None)
    token = getattr(credential, "token", None)
    if not ((isinstance(username, str) and bool(username) and password is not None) or token):
        return {}
    state = getattr(ctx, "lifecycle_state", None)
    if not isinstance(state, actions.RegistryLifecycleState):
        return {}

    observations: dict[str, Any] = {}
    previous = getattr(actions._THREAD_LOCAL_HTTP, "state", None)
    actions._activate_registry_transport(state)
    try:
        with http_target_context(
            ctx.target,
            route_state=state,
            api_prefixes=("/api/v2.0", "/v2", "/service/rest", "/jwt/auth"),
        ):
            status, body, headers, error = actions._http_request(
                str(ctx.host),
                int(ctx.port),
                "GET",
                "/api/v2.0/configurations",
                max(0.05, float(getattr(ctx.args, "timeout", 5.0))),
                headers=actions._auth_headers(username, password, token),
                response_size_cap=512 * 1024,
            )
    finally:
        if previous is None:
            try:
                del actions._THREAD_LOCAL_HTTP.state
            except AttributeError:
                pass
        else:
            actions._THREAD_LOCAL_HTTP.state = previous

    # This endpoint can return credentials and provider configuration. Parse
    # only the two documented fields needed here; retain no body or secrets.
    if error or status != 200 or headers.get("x-redposture-truncated") == "true":
        return {}
    try:
        settings = actions._json_loads_bytes(body)
    except (TypeError, ValueError, UnicodeError):
        return {}
    if not isinstance(settings, dict):
        return {}

    def observe(condition: str, value: bool, source: str) -> None:
        observations[condition] = {
            "value": value,
            "source": source,
            "module": "harbor",
            "host": str(ctx.host),
            "port": int(ctx.port),
            "scope": "selected_harbor_instance",
        }

    auth_mode = settings.get("auth_mode")
    if isinstance(auth_mode, str) and auth_mode in {"db_auth", "ldap_auth", "uaa_auth", "oidc_auth", "http_auth"}:
        observe("harbor.database_auth_backend", auth_mode == "db_auth", "/api/v2.0/configurations.auth_mode")

    self_registration = settings.get("self_registration")
    if type(self_registration) is bool:
        observe(
            "harbor.self_registration_enabled",
            self_registration,
            "/api/v2.0/configurations.self_registration",
        )
    return {"cve_condition_observations": observations} if observations else {}


def collect_nexus_cves(ctx: Any, record: Any) -> dict[str, Any]:
    """Read the Nexus repository catalogue for exact affected hosted formats.

    Only a positive repository match is reported. Nexus documents this list as
    containing repositories for which the current request context has browse
    permission, so an exact match also proves the CVE's read/browse prerequisite.
    An empty or partially visible list is never treated as global absence, and
    no repository names or configuration are retained.
    """
    from .http_headers import http_auth_header_context
    from .modules.registry import actions

    payload = record.to_dict()
    credential = getattr(ctx, "credential", None)
    username = getattr(credential, "username", None)
    password = getattr(credential, "password", None)
    token = getattr(credential, "token", None)
    explicit_credential = any(value is not None for value in (username, password, token))
    selected_identity_verified = (
        payload.get("_cve_credentials_verified") is True or payload.get("provided_credentials_ok") is True
    )
    anonymous_access_confirmed = payload.get("auth_required") is False and not explicit_credential
    if (
        payload.get("is_nexus") is not True
        or payload.get("is_registry") is not True
        or not bool(getattr(getattr(ctx, "args", None), "enum_cve", False))
        or not (selected_identity_verified and explicit_credential or anonymous_access_confirmed)
    ):
        return {}

    headers = actions._auth_headers(username, password, token)
    if http_auth_header_context(headers).custom_header_names:
        # A fixed auth header can make the request belong to another identity.
        return {}

    state = getattr(ctx, "lifecycle_state", None)
    if not isinstance(state, actions.RegistryLifecycleState):
        return {}
    previous = getattr(actions._THREAD_LOCAL_HTTP, "state", None)
    actions._activate_registry_transport(state)
    try:
        with http_target_context(
            getattr(ctx, "target", None),
            route_state=state,
            api_prefixes=("/service/rest", "/v2", "/jwt/auth"),
        ):
            status, body, response_headers, error = actions._http_request(
                str(ctx.host),
                int(ctx.port),
                "GET",
                "/service/rest/v1/repositories",
                max(0.05, float(getattr(ctx.args, "timeout", 5.0))),
                headers=headers,
                response_size_cap=2 * 1024 * 1024,
            )
    finally:
        if previous is None:
            try:
                del actions._THREAD_LOCAL_HTTP.state
            except AttributeError:
                pass
        else:
            actions._THREAD_LOCAL_HTTP.state = previous

    if error or status != 200 or response_headers.get("x-redposture-truncated") == "true":
        return {}
    try:
        repositories = actions._json_loads_bytes(body)
    except (TypeError, ValueError, UnicodeError):
        return {}
    if not isinstance(repositories, list):
        return {}

    affected_formats = {"swift", "terraform", "conda"}
    affected_hosted_repository_present = any(
        isinstance(repository, dict)
        and isinstance(repository.get("format"), str)
        and repository["format"].strip().casefold() in affected_formats
        and isinstance(repository.get("type"), str)
        and repository["type"].strip().casefold() == "hosted"
        for repository in repositories
    )
    if not affected_hosted_repository_present:
        return {}
    source = "GET /service/rest/v1/repositories (browse-visible repository catalogue)"
    scope = "request_context_visible_repository_inventory"
    fact = {
        "value": True,
        "source": source,
        "module": "nexus",
        "host": str(ctx.host),
        "port": int(ctx.port),
        "scope": scope,
    }
    return {
        "cve_condition_observations": {
            "nexus.affected_hosted_repository_present": dict(fact),
            "nexus_repository_read_permission": dict(fact),
        }
    }


def _consul_http_check_redirect_value(checks: Any, *, filtered: bool) -> bool | None:
    """Classify the local agent's HTTP-check redirect settings conservatively."""
    if filtered or not isinstance(checks, dict):
        return None
    complete = True
    for check in checks.values():
        if not isinstance(check, dict):
            complete = False
            continue
        definition = check.get("Definition", check.get("definition"))
        if not isinstance(definition, dict):
            definition = {}
        check_type = check.get("Type", check.get("type"))
        http_url = check.get("HTTP", check.get("http", definition.get("HTTP", definition.get("http"))))
        if isinstance(check_type, str) and check_type.strip().casefold() in {"tcp", "udp", "grpc", "ttl", "script"}:
            continue
        is_http = (isinstance(check_type, str) and "http" in check_type.casefold()) or (
            isinstance(http_url, str) and bool(http_url.strip())
        )
        if not is_http:
            complete = False
            continue
        disable = check.get("DisableRedirects", check.get("disable_redirects"))
        if disable is None:
            disable = definition.get("DisableRedirects", definition.get("disable_redirects"))
        if type(disable) is not bool:
            complete = False
        elif disable is False:
            return True
    return False if complete else None


def collect_consul_cves(ctx: Any, record: Any) -> dict[str, Any]:
    """Read local-agent check definitions; never registers or runs a check."""
    from .modules.consul import actions

    payload = record.to_dict()
    if payload.get("is_consul") is not True or not bool(getattr(ctx.args, "enum_cve", False)):
        return {}
    if payload.get("http_auth_context") or payload.get("custom_header_scopes") is not None:
        return {}

    credential = getattr(ctx, "credential", None)
    selected_verified = (
        payload.get("auth_valid") is True
        and getattr(credential, "source", None) in {"provided", "default"}
        and (
            bool(getattr(credential, "token", None))
            or (
                isinstance(getattr(credential, "username", None), str)
                and bool(getattr(credential, "username", ""))
                and getattr(credential, "password", None) is not None
            )
        )
    )
    anonymous_allowed = payload.get("auth_required") is False
    if not selected_verified and not anonymous_allowed:
        return {}
    state = getattr(ctx, "lifecycle_state", None)
    if not isinstance(state, actions.ConsulLifecycleState):
        return {}

    headers = (
        actions._consul_headers(
            getattr(credential, "token", None),
            getattr(credential, "username", None),
            getattr(credential, "password", None),
        )
        if selected_verified
        else {}
    )
    previous = getattr(actions._THREAD_LOCAL_LIFECYCLE, "state", None)
    actions._THREAD_LOCAL_LIFECYCLE.state = state
    try:
        status, body, response_headers, error = actions._http_request(
            str(ctx.host),
            int(ctx.port),
            "GET",
            "/v1/agent/checks",
            max(0.05, float(getattr(ctx.args, "timeout", 5.0))),
            use_https=(state.origin_scheme or state.scheme) == "https",
            insecure=bool(state.insecure),
            headers=headers,
        )
    except (OSError, TimeoutError, ValueError):
        return {}
    finally:
        if previous is None:
            try:
                del actions._THREAD_LOCAL_LIFECYCLE.state
            except AttributeError:
                pass
        else:
            actions._THREAD_LOCAL_LIFECYCLE.state = previous

    if error or status != 200:
        return {}
    try:
        checks = json.loads(body.decode("utf-8"))
    except (AttributeError, UnicodeDecodeError, json.JSONDecodeError):
        return {}
    filtered = str(response_headers.get("x-consul-results-filtered-by-acls", "")).casefold() == "true"
    redirects_enabled = _consul_http_check_redirect_value(checks, filtered=filtered)
    if redirects_enabled is None:
        return {}
    return {
        "cve_condition_observations": {
            "consul.http_health_check_redirects_enabled": {
                "value": redirects_enabled,
                "source": "GET /v1/agent/checks HTTP check definitions",
                "module": "consul",
                "host": str(ctx.host),
                "port": int(ctx.port),
                "scope": "selected_local_agent",
            }
        }
    }


def collect_clickhouse_cves(ctx: Any, record: Any) -> dict[str, Any]:
    """Reuse a confirmed native-protocol handshake as a positive interface fact."""
    payload = record.to_dict()
    if (
        payload.get("is_clickhouse") is not True
        or payload.get("protocol") != "native"
        or not bool(getattr(ctx.args, "enum_cve", False))
    ):
        return {}
    return {
        "cve_condition_observations": {
            "clickhouse.native_interface_enabled": {
                "value": True,
                "source": "confirmed ClickHouse native-protocol handshake",
                "module": "clickhouse",
                "host": str(ctx.host),
                "port": int(ctx.port),
                "scope": "selected_endpoint",
            }
        }
    }


def collect_rabbitmq_cves(ctx: Any, record: Any) -> dict[str, Any]:
    """Collect RabbitMQ plugin applicability from typed, read-only API evidence."""
    from .modules.rabbitmq import actions

    payload = record.to_dict()
    if payload.get("is_rabbitmq") is not True or not bool(getattr(ctx.args, "enum_cve", False)):
        return {}

    observations: dict[str, Any] = {}

    def observe(name: str, value: bool, source: str) -> None:
        observations[name] = {
            "value": value,
            "source": source,
            "module": "rabbitmq",
            "host": str(ctx.host),
            "port": int(ctx.port),
            "scope": "selected_cluster",
        }

    if payload.get("detection_status") == "confirmed":
        observe(
            "rabbitmq.management_plugin_enabled",
            True,
            "confirmed RabbitMQ Management API/UI detection",
        )

    credential = getattr(ctx, "credential", None)
    verified_identity = payload.get("provided_credentials_ok") is True
    anonymous_open = payload.get("auth_required") is False and getattr(credential, "source", "anonymous") == "anonymous"
    # Do not attribute a result obtained through an injected auth header to the
    # selected credential (or to anonymous access).
    if not (verified_identity or anonymous_open) or actions._header_context(credential) is not None:
        return {"cve_condition_observations": observations} if observations else {}

    state = getattr(ctx, "lifecycle_state", None)
    if not isinstance(state, actions.RabbitMQLifecycleState):
        return {"cve_condition_observations": observations} if observations else {}
    client = state.client(credential if verified_identity else None)
    response = client.get("/api/nodes")
    data = response.data
    if response.outcome == "ok" and isinstance(data, list) and data:
        complete = True
        saw_mqtt = False
        saw_additional_management_extension = False
        additional_management_plugins = {
            "rabbitmq_shovel_management",
            "rabbitmq_federation_management",
            "rabbitmq_tracing",
            "rabbitmq_top",
            "rabbitmq_stream_management",
        }
        node_count = 0
        for node in data:
            if not isinstance(node, dict) or not isinstance(node.get("name"), str) or not node["name"]:
                complete = False
                continue
            if node.get("running") is not True:
                complete = False
                continue
            plugins = node.get("enabled_plugins")
            if not isinstance(plugins, list) or any(not isinstance(plugin, str) for plugin in plugins):
                complete = False
                continue
            node_count += 1
            if "rabbitmq_mqtt" in plugins:
                saw_mqtt = True
            if additional_management_plugins.intersection(plugins):
                saw_additional_management_extension = True
        mqtt_enabled = True if saw_mqtt else False if complete and node_count == len(data) else None
        if mqtt_enabled is not None:
            observe(
                "rabbitmq.mqtt_plugin_enabled",
                mqtt_enabled,
                "GET /api/nodes[].enabled_plugins",
            )
        extensions_enabled = (
            True if saw_additional_management_extension else False if complete and node_count == len(data) else None
        )
        if extensions_enabled is not None:
            observe(
                "rabbitmq.multiple_management_extensions_enabled",
                extensions_enabled,
                "GET /api/nodes[].enabled_plugins",
            )

    # RabbitMQ exposes non-HTTP listener addresses in /api/overview only to
    # identities with monitoring-level visibility. Missing/filtered listener
    # data is not evidence that the backend is bound to a public interface.
    overview = client.get("/api/overview")
    overview_data = overview.data
    listeners = overview_data.get("listeners") if overview.outcome == "ok" and isinstance(overview_data, dict) else None
    if isinstance(listeners, list):
        complete = True
        loopback_bound = False
        for listener in listeners:
            if not isinstance(listener, dict) or not isinstance(listener.get("ip_address"), str):
                complete = False
                continue
            try:
                address = ipaddress.ip_address(listener["ip_address"])
            except ValueError:
                complete = False
                continue
            if address.is_loopback:
                loopback_bound = True
        loopback_observation = True if loopback_bound else False if complete else None
        if loopback_observation is not None:
            observe(
                "rabbitmq.loopback_bound_backend",
                loopback_observation,
                "GET /api/overview.listeners[].ip_address",
            )
    return {"cve_condition_observations": observations} if observations else {}


def collect_zookeeper_cves(ctx: Any, record: Any) -> dict[str, Any]:
    """Read only explicit quorum settings from ZooKeeper's `conf` 4LW response."""
    payload = record.to_dict()
    if (
        payload.get("is_zookeeper") is not True
        or payload.get("is_keeper") is not False
        or not bool(getattr(ctx.args, "enum_cve", False))
    ):
        return {}

    state = getattr(ctx, "lifecycle_state", None)
    zk_state = getattr(state, "zookeeper_state", None)
    config = getattr(zk_state, "selected_transport_config", None)
    transport = str(payload.get("transport") or getattr(config, "mode", ""))
    if transport not in {"plaintext", "tls"} or config is None:
        return {}
    selected_transport = cast(Literal["plaintext", "tls"], transport)

    from .clients.zookeeper import query_four_letter_word

    result = query_four_letter_word(
        str(ctx.host),
        int(ctx.port),
        max(0.05, float(getattr(ctx.args, "timeout", 5.0))),
        "conf",
        transport=selected_transport,
        config=config,
    )
    response = getattr(result, "response", None)
    if getattr(result, "error", None) or not isinstance(response, str) or not response.strip():
        return {}

    settings: dict[str, set[str]] = {}
    server_members: set[str] = set()
    for line in response.splitlines():
        key, separator, value = line.partition("=")
        key = key.strip()
        if not separator or not key:
            continue
        settings.setdefault(key, set()).add(value.strip())
        if re.fullmatch(r"server\.\d+", key) and value.strip():
            server_members.add(key)

    observations: dict[str, Any] = {}
    target = {
        "module": "zookeeper",
        "host": str(ctx.host),
        "port": int(ctx.port),
        "scope": "selected_server",
        "source": "ZooKeeper 4LW conf",
    }
    sasl_values = settings.get("quorum.auth.enableSasl", set())
    sasl_value = next(iter(sasl_values)).casefold() if len(sasl_values) == 1 else ""
    if sasl_value in {"true", "false"}:
        observations["zookeeper.quorum_sasl_enabled"] = {
            "value": sasl_value == "true",
            **target,
        }

    if server_members:
        observations["zookeeper.quorum_configuration_present"] = {"value": True, **target}
    elif {value.casefold() for value in settings.get("standaloneEnabled", set())} == {"true"}:
        # Do not infer standalone mode from a missing server.N entry: older
        # versions and filtered conf responses may omit quorum keys.
        observations["zookeeper.quorum_configuration_present"] = {"value": False, **target}

    return {"cve_condition_observations": observations} if observations else {}


def collect_docker_cves(ctx: Any, record: Any) -> dict[str, Any]:
    """Collect Docker platform and authorization-plugin facts using read-only APIs."""
    payload = record.to_dict()
    if payload.get("is_docker") is not True or not bool(getattr(ctx.args, "enum_cve", False)):
        return {}

    observations: dict[str, Any] = {}

    def observe(key: str, value: bool, source: str) -> None:
        observations[key] = {
            "value": value,
            "source": source,
            "module": "docker",
            "host": str(ctx.host),
            "port": int(ctx.port),
            "scope": "selected_daemon",
        }

    ostype = payload.get("ostype")
    if isinstance(ostype, str):
        normalized_ostype = ostype.strip().casefold()
        if normalized_ostype == "linux":
            observe("docker.non_windows_platform", True, "/version.Os")
        elif normalized_ostype == "windows":
            observe("docker.non_windows_platform", False, "/version.Os")

    credential = getattr(ctx, "credential", None)
    explicit_credential = any(
        getattr(credential, field, None) is not None for field in ("username", "password", "token")
    )
    access_confirmed = (
        (payload.get("auth_required") is False and not explicit_credential)
        or payload.get("_cve_credentials_verified") is True
        or (payload.get("status") == "valid_credentials" and payload.get("tls_client_cert_used") is True)
    )
    if not access_confirmed:
        return {"cve_condition_observations": observations} if observations else {}

    from .modules.docker import actions

    timeout = max(0.05, float(getattr(ctx.args, "timeout", 5.0)))
    target_path = str(getattr(ctx.target, "path", "") or "") if ctx.target is not None else ""
    base_path = infer_http_base_path(target_path, ("/_ping", "/version", "/info", "/containers"))
    client = actions._docker_client(
        str(ctx.host),
        int(ctx.port),
        str(payload.get("transport_mode") or "plaintext"),
        timeout,
        insecure=bool(getattr(ctx.args, "insecure", False)),
        tls_ca=getattr(ctx.args, "tls_ca", None),
        tls_cert=getattr(ctx.args, "tls_cert", None),
        tls_key=getattr(ctx.args, "tls_key", None),
        base_path=base_path,
    )
    try:
        info = client.info()
        plugins = info.get("Plugins") if isinstance(info, dict) else None
        authorization = plugins.get("Authorization") if isinstance(plugins, dict) else None
        if isinstance(authorization, list) and all(isinstance(name, str) for name in authorization):
            observe("docker.authz_plugins_enabled", bool(authorization), "/info.Plugins.Authorization")
    except (actions.DockerEngineError, OSError, ValueError, TimeoutError):
        # Authorization or compatibility failures are inconclusive. They do
        # not prove that the plugin list is empty.
        pass
    finally:
        actions._close_docker_client(client)
    return {"cve_condition_observations": observations} if observations else {}


def _collect_opensearch_cves(ctx: Any, payload: dict[str, Any]) -> dict[str, Any]:
    """Read whether OpenSearch extracts role claims from an IdP-issued JWT.

    The response can contain signing keys and other sensitive settings. It is
    parsed in memory and reduced to one typed applicability fact; response
    values are never copied into the audit record.
    """
    from .http_headers import http_auth_header_context
    from .modules.elastic import actions

    if payload.get("_cve_credentials_verified") is not True:
        return {}
    state = getattr(ctx, "lifecycle_state", None)
    if not isinstance(state, actions.ElasticLifecycleState):
        return {}
    credential = getattr(ctx, "credential", None)
    auth_headers = state.auth_headers.get(actions._elastic_lifecycle_key(ctx))
    if auth_headers is None:
        auth_headers = actions._elastic_headers(
            username=getattr(credential, "username", None),
            password=getattr(credential, "password", None),
            api_token=getattr(credential, "token", None),
        )
    header_context = http_auth_header_context(auth_headers)
    if header_context.custom_header_names and not header_context.matches_intended_credentials:
        return {}

    session = actions._activate_lifecycle_session(ctx, state)
    timeout = max(0.05, float(getattr(ctx.args, "timeout", 5.0)))
    scheme = str(payload.get("scheme") or getattr(ctx.target, "scheme", "") or "").strip().lower()
    if scheme not in {"http", "https"}:
        scheme = "https" if int(ctx.port) in {443, 9200, 9243, 5601} else "http"
    ca_file = str(getattr(ctx.args, "ca_file", "") or "").strip() or None
    insecure = bool(payload.get("insecure_effective"))
    try:
        with (
            http_target_context(
                ctx.target,
                route_state=state,
                api_prefixes=("/_plugins",),
            ),
            actions._elastic_session_scope(session, state),
        ):
            status, body, headers, error = actions._elastic_request(
                str(ctx.host),
                int(ctx.port),
                "/_plugins/_security/api/securityconfig",
                timeout,
                use_https=scheme == "https",
                insecure=insecure,
                ca_file=ca_file,
                headers=auth_headers,
                response_size_cap=1024 * 1024,
            )
    except (OSError, ValueError, TimeoutError):
        return {}

    if error or status != 200 or str(headers.get(actions._RESPONSE_TRUNCATED_HEADER, "")).strip().lower() == "true":
        return {}
    response = actions._load_json_dict(body)
    config = response.get("config") if isinstance(response, dict) else None
    dynamic = config.get("dynamic") if isinstance(config, dict) else None
    authc = dynamic.get("authc") if isinstance(dynamic, dict) else None
    if not isinstance(authc, dict):
        return {}

    complete = True
    enabled = False
    known_authenticator_types = {"basic", "clientcert", "jwt", "kerberos", "openid", "proxy", "saml"}
    for domain in authc.values():
        if not isinstance(domain, dict):
            complete = False
            continue
        http_enabled = domain.get("http_enabled")
        authenticator = domain.get("http_authenticator")
        auth_type = authenticator.get("type") if isinstance(authenticator, dict) else None
        if type(http_enabled) is not bool or not isinstance(auth_type, str) or not auth_type.strip():
            complete = False
            continue
        normalized_type = auth_type.strip().casefold()
        if normalized_type not in known_authenticator_types:
            complete = False
            continue
        if not http_enabled or normalized_type not in {"openid", "saml"}:
            continue

        authenticator_config = authenticator.get("config") if isinstance(authenticator, dict) else None
        if not isinstance(authenticator_config, dict):
            complete = False
            continue
        roles_key = authenticator_config.get("roles_key")
        if roles_key is None:
            # OpenSearch documents that SAML uses no roles when roles_key is
            # unset; OIDC roles are likewise optional and only extracted when
            # roles_key is configured.
            continue
        if isinstance(roles_key, str) and roles_key.strip():
            enabled = True
        elif (
            isinstance(roles_key, list)
            and bool(roles_key)
            and all(isinstance(key, str) and key.strip() for key in roles_key)
        ):
            enabled = True
        else:
            complete = False

    value = True if enabled else False if complete else None
    if value is None:
        return {}
    return {
        "cve_condition_observations": {
            "opensearch.idp_role_claim_extraction_enabled": {
                "value": value,
                "source": "GET /_plugins/_security/api/securityconfig.config.dynamic.authc",
                "module": "elastic",
                "host": str(ctx.host),
                "port": int(ctx.port),
                "scope": "selected_opensearch_cluster",
            }
        }
    }


def collect_elastic_cves(ctx: Any, record: Any) -> dict[str, Any]:
    """Read Elasticsearch/OpenSearch applicability facts without retaining secrets."""
    payload = record.to_dict()
    vendor = str(payload.get("vendor") or "").strip().casefold()
    if payload.get("is_elastic") is not True or not bool(getattr(ctx.args, "enum_cve", False)):
        return {}
    if vendor == "opensearch":
        return _collect_opensearch_cves(ctx, payload)
    if vendor not in {"elasticsearch", "elastic"}:
        return {}
    access_confirmed = (
        payload.get("auth_required") is False
        and not any(getattr(ctx.credential, field, None) is not None for field in ("username", "password", "token"))
    ) or payload.get("_cve_credentials_verified") is True
    if not access_confirmed:
        return {}

    from .modules.elastic import actions

    state = getattr(ctx, "lifecycle_state", None)
    if not isinstance(state, actions.ElasticLifecycleState):
        return {}
    credential = ctx.credential
    auth_headers = state.auth_headers.get(actions._elastic_lifecycle_key(ctx))
    if auth_headers is None:
        auth_headers = actions._elastic_headers(
            username=getattr(credential, "username", None),
            password=getattr(credential, "password", None),
            api_token=getattr(credential, "token", None),
        )
    session = actions._activate_lifecycle_session(ctx, state)
    timeout = max(0.05, float(getattr(ctx.args, "timeout", 5.0)))
    scheme = str(payload.get("scheme") or getattr(ctx.target, "scheme", "") or "").strip().lower()
    if scheme not in {"http", "https"}:
        scheme = "https" if int(ctx.port) in {443, 9200, 9243, 5601} else "http"
    ca_file = str(getattr(ctx.args, "ca_file", "") or "").strip() or None
    insecure = bool(payload.get("insecure_effective"))
    observations: dict[str, Any] = {}
    with (
        http_target_context(
            ctx.target,
            route_state=state,
            api_prefixes=("/_security", "/_plugins", "/_cluster", "/_cat", "/_nodes", "/_ml", "/_inference"),
        ),
        actions._elastic_session_scope(session, state),
    ):
        ml_status, ml_body, _headers, ml_error = actions._elastic_request(
            str(ctx.host),
            int(ctx.port),
            "/_ml/info",
            timeout,
            use_https=scheme == "https",
            insecure=insecure,
            ca_file=ca_file,
            headers=auth_headers,
            response_size_cap=256 * 1024,
        )
        ml_info = actions._load_json_dict(ml_body) if not ml_error and ml_status == 200 else None
        ml_limits = ml_info.get("limits") if isinstance(ml_info, dict) else None
        total_ml_processors = ml_limits.get("total_ml_processors") if isinstance(ml_limits, dict) else None
        if type(total_ml_processors) is int and total_ml_processors >= 0:
            observations["elasticsearch.ml_model_management_available"] = {
                "value": total_ml_processors > 0,
                "source": "/_ml/info.limits.total_ml_processors",
                "module": "elastic",
                "host": str(ctx.host),
                "port": int(ctx.port),
                "scope": "selected_cluster",
            }

        # This API lists endpoint metadata. The custom service may return
        # secret_parameters, so inspect only their presence and discard the
        # response immediately; never retain endpoint IDs, URLs, or values.
        inference_status, inference_body, inference_headers, inference_error = actions._elastic_request(
            str(ctx.host),
            int(ctx.port),
            "/_inference",
            timeout,
            use_https=scheme == "https",
            insecure=insecure,
            ca_file=ca_file,
            headers=auth_headers,
            response_size_cap=256 * 1024,
        )
        inference_truncated = (
            str(inference_headers.get(actions._RESPONSE_TRUNCATED_HEADER, "")).strip().lower() == "true"
        )
        inference_inventory = (
            actions._load_json_dict(inference_body)
            if not inference_error and inference_status == 200 and not inference_truncated
            else None
        )
        endpoints = inference_inventory.get("endpoints") if isinstance(inference_inventory, dict) else None
        if isinstance(endpoints, list):
            valid_inventory = all(
                isinstance(endpoint, dict) and isinstance(endpoint.get("service"), str) for endpoint in endpoints
            )
            custom_endpoints = [
                endpoint for endpoint in endpoints if isinstance(endpoint, dict) and endpoint.get("service") == "custom"
            ]
            if custom_endpoints:
                observations["elasticsearch.custom_inference_configured"] = {
                    "value": True,
                    "source": "/_inference.endpoints[].service",
                    "module": "elastic",
                    "host": str(ctx.host),
                    "port": int(ctx.port),
                    "scope": "selected_cluster",
                }
                secret_states: list[bool] = []
                for endpoint in custom_endpoints:
                    service_settings = endpoint.get("service_settings")
                    secret_parameters = (
                        service_settings.get("secret_parameters") if isinstance(service_settings, dict) else None
                    )
                    if isinstance(secret_parameters, dict) and all(isinstance(name, str) for name in secret_parameters):
                        secret_states.append(bool(secret_parameters))
                if secret_states and any(secret_states):
                    secret_configured: bool | None = True
                elif len(secret_states) == len(custom_endpoints) and valid_inventory:
                    secret_configured = False
                else:
                    secret_configured = None
                if secret_configured is not None:
                    observations["elasticsearch.custom_inference_secret_configured"] = {
                        "value": secret_configured,
                        "source": "/_inference.endpoints[].service_settings.secret_parameters",
                        "module": "elastic",
                        "host": str(ctx.host),
                        "port": int(ctx.port),
                        "scope": "selected_cluster",
                    }
            elif valid_inventory:
                observations["elasticsearch.custom_inference_configured"] = {
                    "value": False,
                    "source": "/_inference.endpoints[].service",
                    "module": "elastic",
                    "host": str(ctx.host),
                    "port": int(ctx.port),
                    "scope": "selected_cluster",
                }
                observations["elasticsearch.custom_inference_secret_configured"] = {
                    "value": False,
                    "source": "/_inference.endpoints[].service_settings.secret_parameters",
                    "module": "elastic",
                    "host": str(ctx.host),
                    "port": int(ctx.port),
                    "scope": "selected_cluster",
                }

        # Both endpoint inventory and inference execution require
        # monitor_inference. Read the current identity's complete privilege
        # set rather than inferring access from the endpoint list alone.
        privilege_status, privilege_body, privilege_headers, privilege_error = actions._elastic_request(
            str(ctx.host),
            int(ctx.port),
            "/_security/user/_privileges",
            timeout,
            use_https=scheme == "https",
            insecure=insecure,
            ca_file=ca_file,
            headers=auth_headers,
            response_size_cap=256 * 1024,
        )
        privilege_truncated = (
            str(privilege_headers.get(actions._RESPONSE_TRUNCATED_HEADER, "")).strip().lower() == "true"
        )
        privilege_info = (
            actions._load_json_dict(privilege_body)
            if not privilege_error and privilege_status == 200 and not privilege_truncated
            else None
        )
        cluster_privileges = privilege_info.get("cluster") if isinstance(privilege_info, dict) else None
        if isinstance(cluster_privileges, list) and all(isinstance(item, str) for item in cluster_privileges):
            observations["elasticsearch.inference_execution_allowed"] = {
                "value": "all" in cluster_privileges or "monitor_inference" in cluster_privileges,
                "source": "/_security/user/_privileges.cluster",
                "module": "elastic",
                "host": str(ctx.host),
                "port": int(ctx.port),
                "scope": "selected_identity",
            }

        def collected_observations() -> dict[str, Any]:
            return {"cve_condition_observations": observations} if observations else {}

        status, cluster_body, _headers, error = actions._elastic_request(
            str(ctx.host),
            int(ctx.port),
            "/_cluster/settings?include_defaults=true&flat_settings=true",
            timeout,
            use_https=scheme == "https",
            insecure=insecure,
            ca_file=ca_file,
            headers=auth_headers,
            response_size_cap=1024 * 1024,
        )
        if error or status != 200:
            return collected_observations()
        cluster_settings = actions._load_json_dict(cluster_body)
        if cluster_settings is None:
            return collected_observations()
        status, nodes_body, _headers, error = actions._elastic_request(
            str(ctx.host),
            int(ctx.port),
            "/_nodes/settings?flat_settings=true",
            timeout,
            use_https=scheme == "https",
            insecure=insecure,
            ca_file=ca_file,
            headers=auth_headers,
            response_size_cap=1024 * 1024,
        )
        if error or status != 200:
            return collected_observations()
        nodes_settings = actions._load_json_dict(nodes_body)
        if nodes_settings is None or not isinstance(nodes_settings.get("nodes"), dict):
            return collected_observations()
        values = actions._merge_settings_values(
            actions._collect_cluster_flat_settings(cluster_settings),
            actions._collect_nodes_flat_settings(nodes_settings),
        )
        candidates: list[bool] = []
        disable_dynamic = values.get("script.disable_dynamic", [])
        if disable_dynamic:
            if all(actions._is_false_setting(value) for value in disable_dynamic):
                candidates.append(True)
            elif all(actions._is_truthy_setting(value) for value in disable_dynamic):
                candidates.append(False)
        inline = values.get("script.inline", [])
        if inline:
            if all(actions._is_truthy_setting(value) for value in inline):
                candidates.append(True)
            elif all(actions._is_false_setting(value) for value in inline):
                candidates.append(False)
        if candidates and len(set(candidates)) == 1:
            observations["elasticsearch.dynamic_scripting_enabled"] = {
                "value": candidates[0],
                "source": "/_cluster/settings + /_nodes/settings",
                "module": "elastic",
                "host": str(ctx.host),
                "port": int(ctx.port),
                "scope": "cluster_and_nodes",
            }
    return {"cve_condition_observations": observations} if observations else {}


def collect_gitlab_cves(ctx: Any, record: Any) -> dict[str, Any]:
    """Read administrator-visible GitLab settings for explicit CVE facts.

    The settings API is read-only and requires an administrator. Only the
    specific booleans and allowed import-source list needed for applicability
    checks are retained; the wider settings response can contain sensitive
    configuration and is never copied into the audit record.
    """
    from .modules.gitlab import actions

    payload = record.to_dict()
    if (
        payload.get("is_gitlab") is not True
        or payload.get("gitlab_surface") not in {"web", "web_and_registry"}
        or not bool(getattr(ctx.args, "enum_cve", False))
    ):
        return {}

    state = getattr(ctx, "lifecycle_state", None)
    if not isinstance(state, actions.GitLabLifecycleState) or not isinstance(state.http, HttpSessionPool):
        return {}

    credential = getattr(ctx, "credential", None)
    token = getattr(credential, "token", None)
    explicit_credential = any(
        getattr(credential, field, None) is not None for field in ("username", "password", "token")
    )
    # Bind facts to the credential selected for this exact record. Lifecycle
    # state can be reused across credential candidates and may hold an older
    # token verdict.
    verified = payload.get("_cve_credentials_verified") is True
    if not verified or not explicit_credential:
        # Application settings are administrator-only. Anonymous visibility
        # of the service does not establish access to this API.
        return {}
    if actions._gitlab_custom_auth_context(token) is not None:
        # A custom auth header does not identify which GitLab account the
        # settings response belongs to, so do not attribute its facts.
        return {}

    scheme = str(state.scheme or getattr(getattr(ctx, "target", None), "scheme", "") or "").lower()
    if scheme not in {"http", "https"}:
        scheme = "https" if int(ctx.port) in {443, 8443} else "http"
    timeout = max(0.05, float(getattr(ctx.args, "timeout", 5.0)))
    with http_target_context(
        ctx.target,
        route_state=state,
        api_prefixes=("/api/v4", "/users/sign_in", "/-"),
    ):
        previous = getattr(actions._THREAD_LOCAL_HTTP, "state", None)
        actions._activate_gitlab_transport(state)
        try:
            status, body, headers, error = actions._http_request(
                str(ctx.host),
                int(ctx.port),
                "GET",
                "/api/v4/application/settings",
                timeout,
                use_https=scheme == "https",
                headers=actions._gitlab_api_headers(token),
                response_size_cap=512 * 1024,
            )
        finally:
            if previous is None:
                try:
                    del actions._THREAD_LOCAL_HTTP.state
                except AttributeError:
                    pass
            else:
                actions._THREAD_LOCAL_HTTP.state = previous

    if error or status != 200 or headers.get("x-redposture-truncated") == "true":
        return {}
    try:
        settings = actions._json_loads_bytes(body)
    except (TypeError, ValueError):
        return {}
    if not isinstance(settings, dict):
        return {}

    observations: dict[str, Any] = {}

    def observe(key: str, value: bool, source: str, *, scope: str = "instance_application_settings") -> None:
        observations[key] = {
            "value": value,
            "source": source,
            "module": "gitlab",
            "host": str(ctx.host),
            "port": int(ctx.port),
            "scope": scope,
        }

    # This setting is the documented instance-wide switch used by the
    # webhook SSRF CVEs. Older GitLab releases may expose the deprecated key.
    current = settings.get("allow_local_requests_from_web_hooks_and_services")
    legacy = settings.get("allow_local_requests_from_hooks_and_services")
    if isinstance(current, bool) and isinstance(legacy, bool) and current != legacy:
        pass  # conflicting API fields are inconclusive
    elif isinstance(current, bool):
        observe("gitlab.webhook_internal_requests_enabled", current, "/api/v4/application/settings")
    elif isinstance(legacy, bool):
        observe("gitlab.webhook_internal_requests_enabled", legacy, "/api/v4/application/settings")

    # This is an instance-level feature switch, not proof that the selected
    # user has the feature permission. Keep the applicability label explicit
    # about that limited scope; absent/non-boolean stays unknown.
    duo_agent_platform_enabled = settings.get("duo_agent_platform_enabled")
    if isinstance(duo_agent_platform_enabled, bool):
        observe(
            "gitlab.duo_agent_platform_enabled",
            duo_agent_platform_enabled,
            "/api/v4/application/settings.duo_agent_platform_enabled",
        )

    # import_sources is an explicit allowlist of project-import providers.
    # A non-empty, well-formed list proves that an import route is allowed.
    # Empty does not prove every project-import path is disabled, so absence
    # of entries deliberately remains unknown instead of becoming False.
    import_sources = settings.get("import_sources")
    if (
        isinstance(import_sources, list)
        and import_sources
        and all(isinstance(item, str) and item.strip() for item in import_sources)
    ):
        observe("gitlab.project_import_enabled", True, "/api/v4/application/settings.import_sources")

    # A true mirror_available setting is positive evidence that project
    # Maintainers may configure repository mirrors. A false value only
    # restricts that capability to Administrators, so it must not be reported
    # as mirroring being unavailable. The setting also does not prove that a
    # particular project has an existing mirror.
    mirror_available = settings.get("mirror_available")
    if mirror_available is True:
        observe(
            "gitlab.project_maintainers_can_configure_mirroring",
            True,
            "/api/v4/application/settings.mirror_available",
        )

    # GitLab self-managed exposes the active instance license through this
    # administrator-only read endpoint. Its body includes licensee PII, so
    # retain only the typed plan/expiry conclusion. Missing, expired, and
    # unsupported license responses are inconclusive: a group may have a
    # separate SaaS subscription, and expired licenses can have grace behavior.
    with http_target_context(
        ctx.target,
        route_state=state,
        api_prefixes=("/api/v4", "/users/sign_in", "/-"),
    ):
        previous = getattr(actions._THREAD_LOCAL_HTTP, "state", None)
        actions._activate_gitlab_transport(state)
        try:
            license_status, license_body, license_headers, license_error = actions._http_request(
                str(ctx.host),
                int(ctx.port),
                "GET",
                "/api/v4/license",
                timeout,
                use_https=scheme == "https",
                headers=actions._gitlab_api_headers(token),
                response_size_cap=128 * 1024,
            )
        finally:
            if previous is None:
                try:
                    del actions._THREAD_LOCAL_HTTP.state
                except AttributeError:
                    pass
            else:
                actions._THREAD_LOCAL_HTTP.state = previous
    if not license_error and license_status == 200 and license_headers.get("x-redposture-truncated") != "true":
        try:
            license = actions._json_loads_bytes(license_body)
        except (TypeError, ValueError):
            license = None
        if isinstance(license, dict):
            plan = license.get("plan")
            expired = license.get("expired")
            if expired is False and isinstance(plan, str) and plan in {"premium", "ultimate"}:
                observe(
                    "gitlab.premium_subscription",
                    True,
                    "/api/v4/license.plan",
                    scope="instance_license",
                )
            elif expired is False and plan == "free":
                observe(
                    "gitlab.premium_subscription",
                    False,
                    "/api/v4/license.plan",
                    scope="instance_license",
                )

    return {"cve_condition_observations": observations} if observations else {}


def collect_qdrant_cves(ctx: Any, record: Any) -> dict[str, Any]:
    """Check the documented Qdrant logger-read endpoint without changing it."""
    from .modules.qdrant import actions

    payload = record.to_dict()
    if payload.get("is_qdrant") is not True or not bool(getattr(ctx.args, "enum_cve", False)):
        return {}
    state = getattr(ctx, "lifecycle_state", None)
    if not isinstance(state, actions.QdrantLifecycleState) or not isinstance(state.http, HttpSessionPool):
        return {}

    credential = getattr(ctx, "credential", None)
    explicit_credential = any(
        getattr(credential, field, None) is not None for field in ("username", "password", "token")
    )
    access_confirmed = payload.get("_cve_credentials_verified") is True or (
        payload.get("auth_required") is False and not explicit_credential
    )
    if not access_confirmed:
        return {}

    api_key = getattr(credential, "token", None)
    headers = actions._qdrant_headers(api_key)
    timeout = max(0.05, float(getattr(ctx.args, "timeout", 5.0)))
    with http_target_context(
        ctx.target,
        route_state=state,
        api_prefixes=("/collections", "/service/info", "/logger"),
    ):
        previous = getattr(actions._THREAD_LOCAL_TRANSPORT, "state", None)
        actions._activate_qdrant_transport(state)
        try:
            status, response, error = actions._http_json_request(
                str(ctx.host),
                int(ctx.port),
                "GET",
                "/logger",
                timeout,
                headers=headers,
                response_size_cap=64 * 1024,
            )
        finally:
            if previous is None:
                try:
                    del actions._THREAD_LOCAL_TRANSPORT.state
                except AttributeError:
                    pass
            else:
                actions._THREAD_LOCAL_TRANSPORT.state = previous

    # Qdrant's LoggerConfig response has known top-level fields. A generic
    # proxy 200 or malformed body is not evidence that the endpoint exists.
    logger_config = isinstance(response, dict) and (
        isinstance(response.get("log_level"), str) or isinstance(response.get("on_disk"), dict)
    )
    if error or status != 200 or not logger_config:
        return {}
    return {
        "cve_condition_observations": {
            "qdrant.logger_endpoint_available": {
                "value": True,
                "source": "GET /logger",
                "module": "qdrant",
                "host": str(ctx.host),
                "port": int(ctx.port),
                "scope": "selected_endpoint_and_identity",
            }
        }
    }


def collect_etcd_cves(ctx: Any, record: Any) -> dict[str, Any]:
    """Reuse the v3 auth verdict already collected during etcd detection."""
    from .modules.etcd import actions

    payload = record.to_dict()
    if payload.get("is_etcd") is not True or not bool(getattr(ctx.args, "enum_cve", False)):
        return {}
    state = getattr(ctx, "lifecycle_state", None)
    if not isinstance(state, actions._EtcdHttpLifecycle) or not isinstance(state.auth_status_enabled, bool):
        return {}
    return {
        "cve_condition_observations": {
            "etcd.authentication_enabled": {
                "value": state.auth_status_enabled,
                "source": "POST /v3/auth/status typed enabled field",
                "module": "etcd",
                "host": str(ctx.host),
                "port": int(ctx.port),
                "scope": "v3_api",
            }
        }
    }


def _vault_empty_principals_default_is_permissive(version: Any, enterprise: Any) -> bool | None:
    """Return the pre-fix Vault SSH default for a version with no role flag."""
    from .cve import normalize_version

    if not isinstance(version, str) or type(enterprise) is not bool:
        return None
    parsed = normalize_version(version)
    if parsed is None:
        return None
    padded = parsed + (0,) * max(0, 3 - len(parsed))
    current = padded[:3]
    if current < (1, 7, 7):
        return False
    if not enterprise:
        return current < (1, 17, 6)
    # Enterprise security fixes were backported to these maintained branches.
    if current[0] != 1:
        return current < (1, 17, 6)
    if current[1] < 15:
        return True
    if current[1] == 15:
        return current[2] < 15
    if current[1] == 16:
        return current[2] < 10
    if current[1] == 17:
        return current[2] < 6
    return False


def collect_vault_cves(ctx: Any, record: Any) -> dict[str, Any]:
    """Read SSH engine mounts and roles without issuing credentials or changing state."""
    from .modules.vault import actions

    payload = record.to_dict()
    if (
        payload.get("is_vault") is not True
        or payload.get("surface") == "ui"
        or not bool(getattr(ctx.args, "enum_cve", False))
        or payload.get("initialized") is not True
        or payload.get("sealed") is not False
    ):
        return {}

    auth_context = payload.get("http_auth_context")
    if isinstance(auth_context, dict) and auth_context.get("source") == "custom_headers":
        return {}
    credential = getattr(ctx, "credential", None)
    token = getattr(credential, "token", None)
    explicit_credential = isinstance(token, str) and bool(token)
    verified_identity = payload.get("status") == "valid_credentials" and explicit_credential
    anonymous_open = payload.get("anonymous_access") is True and not explicit_credential
    if not (verified_identity or anonymous_open):
        return {}

    state = getattr(ctx, "lifecycle_state", None)
    pool = getattr(state, "http", None)
    if not isinstance(pool, HttpSessionPool):
        return {}
    base = payload.get("api_endpoint")
    if not isinstance(base, str) or not base.startswith(("http://", "https://")):
        return {}

    timeout = max(0.05, float(getattr(ctx.args, "timeout", 5.0)))
    deadline = time.monotonic() + min(30.0, max(5.0, timeout * 6.0))
    client = actions._client(ctx)

    def get_json(path: str) -> tuple[int, dict[str, Any] | None]:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return 0, None
        response = actions._request(
            client,
            base,
            path,
            token=token if verified_identity else None,
            timeout=min(timeout, remaining),
        )
        if response.error or response.truncated or response.redirected:
            return response.status, None
        return response.status, actions._json(response)

    observations: dict[str, Any] = {}

    def observe(key: str, value: bool, source: str, scope: str) -> None:
        observations[key] = {
            "value": value,
            "source": source,
            "module": "vault",
            "host": str(ctx.host),
            "port": int(ctx.port),
            "scope": scope,
        }

    try:
        with http_target_context(
            ctx.target,
            route_state=state,
            api_prefixes=("/v1",),
        ):
            status, mount_payload = get_json("/v1/sys/mounts")
            mounts = actions._catalog_entries(mount_payload) if status == 200 else None
            if mounts is None:
                return {}
            ssh_mounts = [name for name, item in mounts.items() if isinstance(item, dict) and item.get("type") == "ssh"]
            observe("vault.ssh_secrets_engine_enabled", bool(ssh_mounts), "GET /v1/sys/mounts", "selected_identity")
            if not ssh_mounts:
                observe(
                    "vault.valid_principals_unrestricted",
                    False,
                    "complete SSH mount and role inventory",
                    "selected_identity",
                )
                return {"cve_condition_observations": observations}

            risky_role_found = False
            all_roles_complete = True
            ca_role_count = 0
            roles_seen = 0
            max_roles = 512
            for mount in ssh_mounts:
                mount_path = mount.rstrip("/")
                if not actions.safe_vault_path(mount_path) or not mount_path:
                    all_roles_complete = False
                    continue
                encoded_mount = quote(mount_path, safe="/")
                list_status, list_payload = get_json(f"/v1/{encoded_mount}/roles?list=true")
                data = list_payload.get("data") if isinstance(list_payload, dict) else None
                names = data.get("keys") if isinstance(data, dict) else None
                key_info = data.get("key_info") if isinstance(data, dict) else None
                if (
                    list_status != 200
                    or not isinstance(names, list)
                    or not all(
                        isinstance(name, str) and bool(name) and actions.safe_vault_path(name) and "/" not in name
                        for name in names
                    )
                ):
                    all_roles_complete = False
                    continue
                if len(names) != len(set(names)):
                    all_roles_complete = False
                    continue
                if roles_seen + len(names) > max_roles:
                    all_roles_complete = False
                    names = names[: max(0, max_roles - roles_seen)]
                for name in names:
                    roles_seen += 1
                    role_status, role_payload = get_json(f"/v1/{encoded_mount}/roles/{quote(name, safe='')}")
                    role = role_payload.get("data") if isinstance(role_payload, dict) else None
                    if role_status != 200 or not isinstance(role, dict):
                        all_roles_complete = False
                        continue
                    key_type = role.get("key_type")
                    if key_type not in {"ca", "otp"} and isinstance(key_info, dict):
                        role_info = key_info.get(name)
                        key_type = role_info.get("key_type") if isinstance(role_info, dict) else None
                    if key_type not in {"ca", "otp"} and any(
                        type(role.get(field)) is bool
                        for field in ("allow_user_certificates", "allow_host_certificates")
                    ):
                        key_type = "ca"
                    if key_type not in {"ca", "otp"}:
                        all_roles_complete = False
                        continue
                    if key_type != "ca":
                        continue
                    ca_role_count += 1
                    default_user = role.get("default_user", "")
                    if not isinstance(default_user, str):
                        all_roles_complete = False
                        continue
                    if default_user.strip():
                        continue
                    allow_empty = role.get("allow_empty_principals")
                    if type(allow_empty) is bool:
                        risky_role_found |= allow_empty
                        continue
                    if "allow_empty_principals" in role:
                        all_roles_complete = False
                        continue
                    old_default = _vault_empty_principals_default_is_permissive(
                        payload.get("version"), payload.get("enterprise")
                    )
                    if old_default is None:
                        all_roles_complete = False
                    else:
                        risky_role_found |= old_default

            if risky_role_found:
                unrestricted: bool | None = True
            elif all_roles_complete:
                unrestricted = False
            else:
                unrestricted = None
            if unrestricted is not None:
                observe(
                    "vault.valid_principals_unrestricted",
                    unrestricted,
                    "GET SSH role inventory and role configuration",
                    f"selected_identity;ca_roles:{ca_role_count};roles_read:{roles_seen}",
                )
    except (OSError, RuntimeError, TimeoutError, ValueError):
        return {"cve_condition_observations": observations} if observations else {}
    return {"cve_condition_observations": observations} if observations else {}


_POSTGRES_CVE_INVENTORY_QUERY = """
SELECT 'extension'::text, extname::text, extversion::text
FROM pg_catalog.pg_extension
UNION ALL
SELECT 'available_extension'::text, name::text, default_version::text
FROM pg_catalog.pg_available_extensions
UNION ALL
SELECT 'language'::text, lanname::text, NULL::text
FROM pg_catalog.pg_language
WHERE lanname IN ('plperl', 'plperlu', 'pltcl', 'pltclu')
UNION ALL
SELECT 'refint_library'::text, probin::text, NULL::text
FROM pg_catalog.pg_proc
WHERE probin IS NOT NULL AND lower(probin) LIKE '%refint%'
UNION ALL
SELECT 'server_banner'::text, pg_catalog.version()::text, NULL::text
""".strip()


def collect_postgres_cves(ctx: Any, record: Any) -> dict[str, Any]:
    """Read PostgreSQL extension, language and build facts for CVE applicability.

    This runs only for explicit ``--enum-cve`` and only after a verified login
    or a positively unauthenticated service. It reads PostgreSQL system
    catalogs and the built-in version string; it creates no database objects
    and invokes no user-defined functions.
    """
    from .modules.postgres import actions
    from .modules.postgres.session import session_scope

    payload = record.to_dict()
    if payload.get("is_postgres") is not True or payload.get("surface") == "ui":
        return {}
    if not bool(getattr(ctx.args, "enum_cve", False)):
        return {}

    database = actions._pg_selected_database(getattr(ctx.args, "database", None)) or "postgres"
    state = getattr(ctx, "lifecycle_state", None)
    cache = getattr(state, "sessions", None)
    evidence: dict[str, Any] = {
        "status": "unavailable",
        "complete": False,
        "reason": "selected_identity_not_verified",
        "source": "pg_catalog.pg_extension,pg_available_extensions,pg_language,pg_proc,version()",
        "scope": f"database:{database}",
        "components": [],
    }
    observations: dict[str, Any] = {}
    credential = getattr(ctx, "credential", None)
    explicit_credential = any(
        getattr(credential, field, None) is not None for field in ("username", "password", "token")
    )
    allowed = payload.get("credential_verified") is True or (
        payload.get("auth_required") is False and not explicit_credential
    )
    if not allowed:
        return {"cve_component_inventory": evidence}

    cfg = actions._pg_tls_config(
        str(getattr(ctx.args, "sslmode", "disable") or "disable"),
        getattr(ctx.args, "ssl_ca", None),
        getattr(ctx.args, "ssl_cert", None),
        getattr(ctx.args, "ssl_key", None),
        getattr(ctx.args, "ssl_server_name", None),
    )
    username = ctx.credential.username or "postgres"
    password = ctx.credential.password
    query_error: str | None = None
    parsed_rows: list[tuple[str, str, str | None]] = []
    complete = False
    try:
        with session_scope(
            ctx.host,
            ctx.port,
            float(getattr(ctx.args, "timeout", 5.0)),
            username=username,
            password=password,
            database=database,
            tls_config=cfg,
            cache=cache,
            reuse=True,
            retain=lambda: complete,
        ) as (sock, _session):
            rows, query_error = actions._pg_query_rows(sock, _POSTGRES_CVE_INVENTORY_QUERY)
            malformed = False
            for row in rows:
                if (
                    not isinstance(row, (list, tuple))
                    or len(row) != 3
                    or not isinstance(row[0], str)
                    or not row[0]
                    or not isinstance(row[1], str)
                    or not row[1]
                    or (row[2] is not None and not isinstance(row[2], str))
                ):
                    malformed = True
                    break
                parsed_rows.append((row[0], row[1], row[2]))
            if malformed:
                query_error = (
                    f"{query_error}; malformed PostgreSQL component inventory row"
                    if query_error
                    else ("malformed PostgreSQL component inventory row")
                )
            complete = query_error is None
    except Exception as exc:  # noqa: BLE001 - applicability must stay inconclusive
        query_error = f"{type(exc).__name__}: {exc}"

    if query_error:
        denied = "permission denied" in query_error.casefold() or "not authorized" in query_error.casefold()
        evidence.update(
            status="denied" if denied else "partial" if parsed_rows else "unavailable",
            reason="component_inventory_access_denied" if denied else "catalog_query_incomplete",
            error_detail=query_error,
        )
    else:
        evidence.update(status="complete", complete=True, reason="complete_read_only_catalog_inventory")

    extensions: set[str] = set()
    languages: set[str] = set()
    available: set[str] = set()
    refint_observed = False
    server_bits: int | None = None
    for kind, identifier, version in parsed_rows:
        if kind == "extension":
            extensions.add(identifier)
            evidence["components"].append(
                {"name": identifier, "version": version, "kind": "extension", "scope": database}
            )
        elif kind == "available_extension":
            available.add(identifier)
            evidence["components"].append(
                {"name": identifier, "version": version, "kind": "available_extension", "scope": "server"}
            )
        elif kind == "language":
            languages.add(identifier)
            evidence["components"].append(
                {"name": identifier, "version": None, "kind": "procedural_language", "scope": database}
            )
        elif kind == "refint_library":
            # Do not interpret arbitrary matching paths as the PostgreSQL
            # contrib library. Presence is emitted only for the exact module.
            normalized = identifier.replace("\\", "/").casefold().rsplit("/", 1)[-1]
            if normalized in {"refint", "refint.so", "refint.dll", "refint.dylib"}:
                refint_observed = True
                evidence["components"].append(
                    {"name": identifier, "version": None, "kind": "module_function", "scope": database}
                )
        elif kind == "server_banner":
            if "32-bit" in identifier:
                server_bits = 32
            elif "64-bit" in identifier:
                server_bits = 64

    if complete:
        source = evidence["source"]
        scope = evidence["scope"]

        def observe(value: bool, *, observation_scope: str = scope) -> dict[str, Any]:
            return {
                "value": value,
                "source": source,
                "module": "postgres",
                "host": str(ctx.host),
                "port": int(ctx.port),
                "scope": observation_scope,
            }

        observations.update(
            {
                "postgres.plperl_extension_present": observe(bool({"plperl", "plperlu"} & languages)),
                "postgres.pltcl_or_plperl_present": observe(bool({"plperl", "plperlu", "pltcl", "pltclu"} & languages)),
                "postgres.intarray_extension_present": observe("intarray" in extensions),
            }
        )
        # A database catalog cannot prove that an unreferenced contrib shared
        # library is absent from the server filesystem. A positive exact hit is
        # useful; absence remains unknown.
        if refint_observed:
            observations["postgres.refint_module_present"] = observe(True)
        if server_bits in {32, 64}:
            observations["postgres.32_bit_build"] = observe(server_bits == 32, observation_scope="server_build")
        evidence["available_extensions_count"] = len(available)

    return {"cve_component_inventory": evidence, "cve_condition_observations": observations}


def _mongo_cve_observation(ctx: Any, condition: str, value: bool, *, source: str, scope: str) -> dict[str, Any]:
    return {
        condition: {
            "value": value,
            "source": source,
            "module": "mongodb",
            "host": str(ctx.host),
            "port": int(ctx.port),
            "scope": scope,
        }
    }


def _mongo_command_succeeded(response: Any) -> bool:
    if not isinstance(response, dict):
        return False
    ok = response.get("ok")
    return not isinstance(ok, bool) and isinstance(ok, (int, float)) and ok == 1


def _mongo_privilege_condition_values(privileges: Any) -> tuple[bool, bool] | None:
    """Return monitoring and collection-write facts from a complete privilege list."""
    if not isinstance(privileges, list):
        return None
    monitoring = False
    collection_write = False
    write_actions = {"insert", "update", "remove", "createcollection", "createindex", "anyaction"}
    for privilege in privileges:
        if not isinstance(privilege, dict):
            return None
        resource = privilege.get("resource")
        actions = privilege.get("actions")
        if (
            not isinstance(resource, dict)
            or not isinstance(actions, list)
            or not all(isinstance(action, str) for action in actions)
        ):
            return None
        if any(key in resource and type(resource[key]) is not bool for key in ("cluster", "anyResource")):
            return None
        if "db" in resource and not isinstance(resource["db"], str):
            return None
        if "collection" in resource and not isinstance(resource["collection"], str):
            return None
        normalized_actions = {action.casefold() for action in actions}
        cluster_resource = resource.get("cluster") is True or resource.get("anyResource") is True
        if cluster_resource and ("serverstatus" in normalized_actions or "anyaction" in normalized_actions):
            monitoring = True
        database = resource.get("db")
        collection = resource.get("collection")
        data_resource = resource.get("anyResource") is True or (
            isinstance(database, str)
            and not resource.get("cluster")
            and (collection is None or isinstance(collection, str))
        )
        if data_resource and normalized_actions & write_actions:
            collection_write = True
    return monitoring, collection_write


def _mongo_authorization_disabled_value(security: Any) -> bool | None:
    """Return only an explicit, internally consistent authorization setting."""
    if not isinstance(security, dict):
        return None
    authorization = security.get("authorization")
    transition = security.get("transitionToAuth")
    if authorization is not None and authorization not in {"enabled", "disabled"}:
        return None
    if "transitionToAuth" in security and type(transition) is not bool:
        return None
    keyfile = security.get("keyFile")
    has_keyfile = isinstance(keyfile, str) and bool(keyfile.strip())

    # A key file alongside explicitly disabled authorization is contradictory
    # evidence. Do not let either field alone produce a confident result.
    if authorization == "disabled" and has_keyfile:
        return None
    if transition is True:
        return True
    if authorization == "disabled":
        return True
    if authorization == "enabled" or has_keyfile:
        return False
    return None


def collect_mongodb_cves(ctx: Any, record: Any) -> dict[str, Any]:
    """Collect explicitly returned MongoDB config and selected-user privileges.

    Only `--enum-cve` invokes this path. It uses read-only MongoDB commands,
    keeps no returned configuration or identity data, and only emits typed
    facts when the corresponding response is complete and target-bound.
    """
    from .modules.mongodb import actions

    payload = record.to_dict()
    if payload.get("is_mongodb") is not True or not bool(getattr(ctx.args, "enum_cve", False)):
        return {}

    status = str(payload.get("status") or "")
    credential = getattr(ctx, "credential", None)
    verified_identity = status in {"valid_credentials", "weak_default_creds"} and isinstance(
        payload.get("effective_username"), str
    )
    anonymous_open = payload.get("auth_required") is False and status in {
        "open_no_auth",
        "invalid_credentials_anonymous",
    }
    if not verified_identity and not anonymous_open:
        return {}

    username = getattr(credential, "username", None) if verified_identity else None
    password = getattr(credential, "password", None) if verified_identity else None
    if verified_identity and (not isinstance(username, str) or not username):
        return {}
    auth_db = str(getattr(ctx.args, "auth_db", None) or "admin")
    timeout = float(getattr(ctx.args, "timeout", 5.0) or 5.0)
    if timeout <= 0:
        return {}
    tls = bool(getattr(ctx.args, "tls", False))
    tls_ca = getattr(ctx.args, "tls_ca", None)
    tls_cert_key = getattr(ctx.args, "tls_cert_key", None)
    tls_insecure = bool((tls or tls_cert_key) and not tls_ca)
    observations: dict[str, Any] = {}
    client: Any = None
    try:
        client = actions._open_client(
            str(ctx.host),
            int(ctx.port),
            timeout,
            username=username,
            password=password,
            auth_db=auth_db,
            **actions._mongodb_tls_kwargs(tls, tls_ca, tls_cert_key, tls_insecure),
        )
        try:
            options = client.run_command("admin", {"getCmdLineOpts": 1})
        except Exception:
            options = None
        if _mongo_command_succeeded(options) and isinstance(options.get("parsed"), dict):
            parsed = options["parsed"]
            security = parsed.get("security")
            if isinstance(security, dict):
                javascript_enabled = security.get("javascriptEnabled")
                if type(javascript_enabled) is bool:
                    observations.update(
                        _mongo_cve_observation(
                            ctx,
                            "mongodb.server_side_javascript_enabled",
                            javascript_enabled,
                            source="admin.getCmdLineOpts parsed.security.javascriptEnabled",
                            scope="selected_server_configuration",
                        )
                    )

                authorization_disabled = _mongo_authorization_disabled_value(security)
                if authorization_disabled is not None:
                    observations.update(
                        _mongo_cve_observation(
                            ctx,
                            "mongodb.authorization_disabled_by_config",
                            authorization_disabled,
                            source="admin.getCmdLineOpts parsed.security.authorization",
                            scope="selected_server_configuration",
                        )
                    )

        if verified_identity:
            try:
                identity = client.run_command("admin", {"connectionStatus": 1, "showPrivileges": True})
            except Exception:
                identity = None
            auth_info = identity.get("authInfo") if _mongo_command_succeeded(identity) else None
            users = auth_info.get("authenticatedUsers") if isinstance(auth_info, dict) else None
            privileges = auth_info.get("authenticatedUserPrivileges") if isinstance(auth_info, dict) else None
            identity_matches = isinstance(users, list) and any(
                isinstance(user, dict) and user.get("user") == username and user.get("db") == auth_db for user in users
            )
            privilege_values = _mongo_privilege_condition_values(privileges) if identity_matches else None
            if privilege_values is not None:
                monitoring, collection_write = privilege_values
                source = "admin.connectionStatus(showPrivileges=true).authInfo.authenticatedUserPrivileges"
                observations.update(
                    _mongo_cve_observation(
                        ctx,
                        "mongodb.monitoring_privilege",
                        monitoring,
                        source=source,
                        scope="selected_authenticated_identity",
                    )
                )
                observations.update(
                    _mongo_cve_observation(
                        ctx,
                        "mongodb.collection_write_privilege",
                        collection_write,
                        source=source,
                        scope="selected_authenticated_identity",
                    )
                )
    except Exception:
        # Applicability collection is best-effort; transport, auth and malformed
        # responses all leave the corresponding condition unknown.
        pass
    finally:
        close = getattr(client, "close", None)
        if callable(close):
            try:
                close()
            except Exception:
                pass
    return {"cve_condition_observations": observations} if observations else {}


def _redis_reply_text(value: Any) -> str | None:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value if isinstance(value, str) else None


def _redis_acl_dryrun(actions: Any, sock: Any, username: str, command: tuple[str, ...]) -> bool | None:
    kind, value = actions._send_cmd(sock, "ACL", "DRYRUN", username, *command)
    if kind == "simple" and _redis_reply_text(value) == "OK":
        return True
    if kind != "error":
        return None
    detail = _redis_reply_text(value)
    if detail is None:
        return None
    denied_name = None
    for candidate in (f"{command[0]}|{command[1]}" if len(command) > 1 else "", command[0]):
        marker = f"no permissions to run the '{candidate.casefold()}' command"
        if candidate and marker in detail.casefold():
            denied_name = candidate
            break
    return False if denied_name else None


def _redis_memory_limit_positive(value: str) -> bool | None:
    match = re.fullmatch(r"([0-9]+)(?:b|k|kb|m|mb|g|gb|t|tb)?", value.strip(), re.IGNORECASE)
    if match is None:
        return None
    return int(match.group(1)) > 0


def _redis_client_eviction_enabled(reply_kind: str, reply_value: Any) -> bool | None:
    """Read the configured client-eviction threshold without changing it."""
    if reply_kind != "array" or not isinstance(reply_value, list) or len(reply_value) != 4:
        return None
    fields: dict[str, str] = {}
    for index in (0, 2):
        name = _redis_reply_text(reply_value[index])
        value = _redis_reply_text(reply_value[index + 1])
        if name is None or value is None or name in fields:
            return None
        fields[name.casefold()] = value.strip()
    if set(fields) != {"maxmemory-clients", "maxmemory"}:
        return None

    client_limit = fields["maxmemory-clients"]
    percentage = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)%", client_limit)
    if percentage is not None:
        amount = percentage.group(1)
        if not any(char in "123456789" for char in amount):
            return False
        maxmemory_enabled = _redis_memory_limit_positive(fields["maxmemory"])
        return True if maxmemory_enabled is True else None

    return _redis_memory_limit_positive(client_limit)


def collect_redis_cves(ctx: Any, record: Any) -> dict[str, Any]:
    """Collect non-mutating Redis/Valkey build/config/ACL facts for CVE applicability."""
    from .modules.redis import actions

    payload = record.to_dict()
    implementation = str(payload.get("implementation") or "")
    if (
        payload.get("is_redis") is not True
        or implementation not in {"redis", "valkey"}
        or payload.get("surface") == "ui"
    ):
        return {}
    if not bool(getattr(ctx.args, "enum_cve", False)):
        return {}

    observations = dict(payload.get("cve_condition_observations") or {})
    status = str(payload.get("status") or "")
    if (
        implementation == "valkey"
        and payload.get("transport_mode") == "tls"
        and status in {"open_no_auth", "valid_credentials", "weak_default_creds"}
    ):
        observations["valkey.tls_enabled"] = {
            "value": True,
            "source": "confirmed TLS transport used for Valkey protocol detection",
            "module": "redis",
            "implementation": "valkey",
            "host": str(ctx.host),
            "port": int(ctx.port),
            "scope": "selected_endpoint",
        }
    state = ctx.lifecycle_state
    if not isinstance(state, actions.RedisAuditLifecycleState):
        return {"cve_condition_observations": observations} if observations else {}
    # In exhaustive credential mode, selected_sock belongs to the first
    # accepted identity while sock may belong to a later rejected candidate.
    sock = state.selected_sock if state.selected_sock is not None else state.sock
    if sock is None or state.protected_mode:
        return {"cve_condition_observations": observations} if observations else {}
    if status not in {"open_no_auth", "valid_credentials", "weak_default_creds"}:
        return {"cve_condition_observations": observations} if observations else {}

    username = str(ctx.credential.username or state.active_username or "default")
    source = "ACL DRYRUN"

    def observe(
        key: str,
        value: bool | None,
        scope: str = "selected_identity",
        evidence_source: str = source,
    ) -> None:
        if value is None:
            return
        observations[key] = {
            "value": value,
            "source": evidence_source,
            # Redis and Valkey share the transport module. Keep target binding
            # aligned with the audit record and retain implementation as a
            # separate discriminator.
            "module": "redis",
            "implementation": implementation,
            "host": str(ctx.host),
            "port": int(ctx.port),
            "scope": scope,
        }

    original_timeout = getattr(sock, "gettimeout", lambda: None)()
    deadline = time.monotonic() + max(0.001, float(getattr(ctx.args, "timeout", 5.0)))
    failure: str | None = None
    try:

        def set_remaining_timeout() -> bool:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            sock.settimeout(min(original_timeout, remaining) if original_timeout else remaining)
            return True

        if implementation == "redis":

            def config_change_allowed(parameter: str) -> bool | None:
                if not set_remaining_timeout():
                    return None
                return _redis_acl_dryrun(actions, sock, username, ("CONFIG", "SET", parameter, "1"))

            # These CVEs describe low-privilege exploitation paths that first
            # require changing configuration to extreme values. ACL DRYRUN
            # checks the selected identity's permission without changing any
            # active setting; it does not claim the current value is unsafe.
            proto_allowed = config_change_allowed("proto-max-bulk-len")
            observe("redis.proto_max_bulk_len_change_allowed", proto_allowed)

            query_buffer_allowed = config_change_allowed("client-query-buffer-limit")
            stream_config_allowed = (
                True
                if proto_allowed is True and query_buffer_allowed is True
                else False
                if proto_allowed is False or query_buffer_allowed is False
                else None
            )
            observe("redis.stream_limit_config_change_allowed", stream_config_allowed)

            observe(
                "redis.intset_limit_config_change_allowed",
                config_change_allowed("set-max-intset-entries"),
            )

            ziplist_permissions = [
                config_change_allowed(parameter)
                for parameter in (
                    "hash-max-ziplist-entries",
                    "hash-max-ziplist-value",
                    "zset-max-ziplist-entries",
                    "zset-max-ziplist-value",
                )
            ]
            ziplist_config_allowed = (
                True
                if any(value is True for value in ziplist_permissions)
                else False
                if all(value is False for value in ziplist_permissions)
                else None
            )
            observe("redis.ziplist_limit_config_change_allowed", ziplist_config_allowed)

            # CVE-2023-36824 includes an authenticated COMMAND GETKEYS path.
            # ACL DRYRUN simulates only benign PING key extraction and does
            # not execute COMMAND. This is positive-only: a denial does not
            # exclude the separate ACL key-pattern path, so it stays unknown.
            getkeys_permissions = []
            for subcommand in ("GETKEYS", "GETKEYSANDFLAGS"):
                if not set_remaining_timeout():
                    break
                getkeys_permissions.append(
                    _redis_acl_dryrun(
                        actions,
                        sock,
                        username,
                        ("COMMAND", subcommand, "PING"),
                    )
                )
            if any(permission is True for permission in getkeys_permissions):
                observe(
                    "redis.getkeys_or_acl_condition",
                    True,
                    evidence_source="ACL DRYRUN COMMAND GETKEYS/GETKEYSANDFLAGS PING",
                )

            # The CVE-2026-23479 race requires client eviction while a blocked
            # command is being re-executed. CONFIG GET is read-only; a
            # configured non-zero threshold makes eviction possible, while
            # zero rules it out. This does not reproduce the race itself.
            if set_remaining_timeout():
                config_kind, config_value = actions._send_cmd(
                    sock,
                    "CONFIG",
                    "GET",
                    "maxmemory-clients",
                    "maxmemory",
                )
                observe(
                    "redis.blocked_client_flow_available",
                    _redis_client_eviction_enabled(config_kind, config_value),
                    scope="server_configuration",
                    evidence_source="CONFIG GET maxmemory-clients maxmemory",
                )

        checks: tuple[tuple[str, tuple[str, ...]], ...]
        if implementation == "valkey":
            # ACL DRYRUN simulates authorization without executing EVAL/EVALSHA
            # or touching data. The Valkey advisory documents both commands
            # as the ACL workaround for the Lua issue.
            eval_allowed = _redis_acl_dryrun(actions, sock, username, ("EVAL", "return 1", "0"))
            evalsha_allowed = _redis_acl_dryrun(
                actions,
                sock,
                username,
                ("EVALSHA", "0" * 40, "0"),
            )
            lua_command_allowed = (
                True
                if eval_allowed is True or evalsha_allowed is True
                else False
                if eval_allowed is False and evalsha_allowed is False
                else None
            )
            observe(
                "valkey.lua_script_command_allowed",
                lua_command_allowed,
                evidence_source="ACL DRYRUN EVAL/EVALSHA",
            )
            checks = (
                (
                    "valkey.restore_command_allowed",
                    ("RESTORE", "__redposture_acl_check__", "0", "invalid-rdb"),
                ),
            )
        else:
            checks = (
                ("redis.eval_command_allowed", ("EVAL", "return 1", "0")),
                ("redis.restore_command_allowed", ("RESTORE", "__redposture_acl_check__", "0", "invalid-rdb")),
                ("redis.stralgo_command_allowed", ("STRALGO", "LCS", "STRINGS", "", "")),
                ("redis.copy_command_allowed", ("COPY", "__redposture_source__", "__redposture_destination__")),
                (
                    "redis.xackdel_command_allowed",
                    ("XACKDEL", "__redposture_stream__", "__redposture_group__", "IDS", "1", "0-0"),
                ),
            )
        for key, command in checks:
            if not set_remaining_timeout():
                break
            observe(key, _redis_acl_dryrun(actions, sock, username, command))

        if implementation == "valkey":
            return {"cve_condition_observations": observations} if observations else {}

        # ACL DRYRUN simulates authorization without running CONFIG SET. This
        # evidence is tied to the selected identity and does not claim a risky
        # runtime value is currently configured.
        if set_remaining_timeout():
            observe(
                "redis.client_output_buffer_config_condition",
                _redis_acl_dryrun(
                    actions,
                    sock,
                    username,
                    ("CONFIG", "SET", "client-output-buffer-limit", "normal", "0", "0", "0"),
                ),
            )

        if set_remaining_timeout():
            kind, response = actions._send_cmd(sock, "INFO", "REPLICATION")
            replication = _redis_reply_text(response) if kind == "bulk" else None
            role = None
            if replication is not None:
                roles = [
                    line.partition(":")[2].strip().casefold()
                    for line in replication.splitlines()
                    if line.partition(":")[0].strip().casefold() == "role"
                ]
                if len(roles) == 1 and roles[0] in {"master", "slave", "replica"}:
                    role = roles[0]
            if role == "master":
                observe(
                    "redis.replica_read_only_exploitable",
                    False,
                    scope="server_role",
                    evidence_source="INFO REPLICATION role",
                )
            elif role in {"slave", "replica"} and set_remaining_timeout():
                kind, response = actions._send_cmd(sock, "CONFIG", "GET", "replica-read-only")
                config_value = None
                if kind == "array" and isinstance(response, list) and len(response) == 2:
                    key, value = (_redis_reply_text(item) or "" for item in response)
                    if key == "replica-read-only" and value in {"yes", "no"}:
                        config_value = value
                if config_value == "no":
                    observe(
                        "redis.replica_read_only_exploitable",
                        True,
                        scope="replica_configuration",
                        evidence_source="INFO REPLICATION + CONFIG GET replica-read-only",
                    )
                elif config_value == "yes" and set_remaining_timeout():
                    can_disable = _redis_acl_dryrun(
                        actions,
                        sock,
                        username,
                        ("CONFIG", "SET", "replica-read-only", "no"),
                    )
                    observe(
                        "redis.replica_read_only_exploitable",
                        can_disable,
                        scope="selected_identity_and_replica_configuration",
                        evidence_source="INFO REPLICATION + CONFIG GET + ACL DRYRUN",
                    )
    except (OSError, ValueError, ConnectionError, TimeoutError) as exc:
        failure = f"{type(exc).__name__}: {exc}"
        actions.close_redis_lifecycle_state(state)
    finally:
        try:
            sock.settimeout(original_timeout)
        except (AttributeError, OSError):
            pass
    result: dict[str, Any] = {"cve_condition_observations": observations} if observations else {}
    if failure:
        result["cve_check_error_detail"] = failure
    return result


def collect_keycloak_cves(ctx: Any, record: Any) -> dict[str, Any]:
    """Inspect read-only Keycloak IdP/client configuration for SAML/JWT CVEs.

    Only a verified, explicitly selected bearer identity is used. The API
    responses can contain provider keys and client metadata, so this collector
    keeps only booleans and never copies response bodies or identifiers into
    the audit record.
    """
    from .modules.keycloak import actions

    payload = record.to_dict()
    if payload.get("is_keycloak") is not True or not bool(getattr(ctx.args, "enum_cve", False)):
        return {}
    credential = getattr(ctx, "credential", None)
    token = actions._candidate_token(ctx)
    if (
        payload.get("_cve_credentials_verified") is not True
        or getattr(credential, "source", None) not in {"provided", "default"}
        or not token
        or actions._header_context(token) is not None
    ):
        return {}
    state = getattr(ctx, "lifecycle_state", None)
    pool = getattr(state, "http", None)
    if not isinstance(state, actions.KeycloakLifecycleState) or not isinstance(pool, HttpSessionPool):
        return {}
    target = getattr(ctx, "target", None)
    if target is None:
        return {}
    base = str(payload.get("api_endpoint") or "").rstrip("/")
    if not base:
        return {}

    timeout = max(0.05, float(getattr(ctx.args, "timeout", 5.0) or 5.0))
    deadline = time.monotonic() + max(2.0, min(15.0, timeout * 3.0))
    client = actions._client(ctx)
    headers = {"Accept": "application/json", "Authorization": f"Bearer {token}"}
    # Keep the inventory request count and elapsed time bounded. Hitting a
    # bound makes negative evidence incomplete; already observed positives
    # remain usable.
    max_realms = 256
    page_size = 100
    max_client_pages_per_realm = 100

    def request(path: str) -> HttpResponse | None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        try:
            with http_target_context(target, route_state=state, api_prefixes=("/admin",)):
                response = client.get(base + path, headers=headers, timeout=min(timeout, remaining))
        except (OSError, TimeoutError, ValueError, RuntimeError):
            return None
        return response

    def json_list(path: str) -> list[Any] | None:
        response = request(path)
        return _json_keycloak_list(response) if response is not None else None

    # Keycloak filters GET /admin/realms to realms visible to this identity.
    # A verified bearer token alone therefore cannot support server-wide
    # negative evidence. Only the target-accepted master-realm server-admin
    # role makes an exhausted accessible-realm inventory complete.
    server_admin_scope = actions._token_has_master_admin_role(token)
    cached_realms = actions._previous_realms(ctx, base, token)
    realm_names_complete = server_admin_scope and cached_realms is not None
    realm_names = list(cached_realms or [])
    if cached_realms is None:
        realms_response = request("/admin/realms")
        names = actions._realm_names(realms_response) if realms_response is not None else None
        if names is not None:
            realm_names = names
            realm_names_complete = server_admin_scope
    detected_realm = payload.get("detected_realm")
    if isinstance(detected_realm, str) and detected_realm:
        realm_names = [detected_realm, *(name for name in realm_names if name != detected_realm)]
    if len(realm_names) > max_realms:
        realm_names = realm_names[:max_realms]
        realm_names_complete = False
    if not realm_names:
        return {}

    saml_configured = False
    disabled_saml_configured = False
    saml_inventory_complete = realm_names_complete
    disabled_saml_inventory_complete = realm_names_complete
    jwt_grant_enabled = False
    jwt_inventory_complete = realm_names_complete

    for realm in realm_names:
        if time.monotonic() >= deadline:
            saml_inventory_complete = False
            disabled_saml_inventory_complete = False
            jwt_inventory_complete = False
            break
        if not isinstance(realm, str) or not realm or len(realm) > 128:
            saml_inventory_complete = False
            disabled_saml_inventory_complete = False
            jwt_inventory_complete = False
            continue
        prefix = "/admin/realms/" + quote(realm, safe="")
        providers = json_list(prefix + "/identity-provider/instances")
        if providers is None:
            saml_inventory_complete = False
            disabled_saml_inventory_complete = False
            jwt_inventory_complete = False
            continue

        realm_saml_complete = True
        realm_jwt_candidates: list[tuple[str, Any]] = []
        for provider in providers:
            if not isinstance(provider, dict):
                realm_saml_complete = False
                jwt_inventory_complete = False
                continue
            provider_id = provider.get("providerId")
            alias = provider.get("alias")
            if not isinstance(provider_id, str) or not provider_id:
                realm_saml_complete = False
                jwt_inventory_complete = False
                continue
            if provider_id.casefold() == "saml":
                saml_configured = True
                enabled = provider.get("enabled")
                if enabled is False:
                    disabled_saml_configured = True
                elif enabled is not True:
                    disabled_saml_inventory_complete = False
            config = provider.get("config")
            if provider_id.casefold() in {"oidc", "keycloak-oidc", "jwt-authorization-grant"}:
                if not isinstance(alias, str) or not alias:
                    jwt_inventory_complete = False
                    continue
                enabled = provider.get("enabled")
                if type(enabled) is not bool:
                    jwt_inventory_complete = False
                    continue
                if not enabled:
                    continue
                if not isinstance(config, dict):
                    jwt_inventory_complete = False
                    continue
                grant_enabled = config.get("jwtAuthorizationGrantEnabled")
                if not isinstance(grant_enabled, str) or grant_enabled.casefold() not in {"true", "false"}:
                    jwt_inventory_complete = False
                    continue
                if grant_enabled.casefold() == "false":
                    continue
                use_jwks = config.get("useJwksUrl")
                if not isinstance(use_jwks, str) or use_jwks.casefold() not in {"true", "false"}:
                    jwt_inventory_complete = False
                    continue
                if use_jwks.casefold() == "true":
                    continue
                public_key = config.get("publicKeySignatureVerifier")
                if not isinstance(public_key, str) or not public_key.strip():
                    continue
                signature_alg = config.get("jwtAuthorizationGrantAssertionSignatureAlg")
                if signature_alg is not None and not isinstance(signature_alg, str):
                    jwt_inventory_complete = False
                    continue
                if signature_alg not in {None, ""}:
                    continue
                realm_jwt_candidates.append((alias, provider))

        if not realm_saml_complete:
            saml_inventory_complete = False
        if not realm_saml_complete:
            disabled_saml_inventory_complete = False
        if not realm_jwt_candidates or jwt_grant_enabled:
            continue

        client_inventory_complete = True
        matched_client = False
        seen_client_ids: set[str] = set()
        aliases = {alias for alias, _provider in realm_jwt_candidates}
        for page_number in range(max_client_pages_per_realm):
            offset = page_number * page_size
            clients = json_list(f"{prefix}/clients?first={offset}&max={page_size}")
            if clients is None:
                client_inventory_complete = False
                break
            for item in clients:
                if not isinstance(item, dict):
                    client_inventory_complete = False
                    continue
                client_id = item.get("id")
                enabled = item.get("enabled")
                public_client = item.get("publicClient")
                attributes = item.get("attributes", {})
                if (
                    not isinstance(client_id, str)
                    or not client_id
                    or type(enabled) is not bool
                    or type(public_client) is not bool
                    or not isinstance(attributes, dict)
                ):
                    client_inventory_complete = False
                    continue
                if client_id in seen_client_ids:
                    client_inventory_complete = False
                    break
                seen_client_ids.add(client_id)
                if not enabled or public_client:
                    continue
                grant_enabled = attributes.get("oauth2.jwt.authorization.grant.enabled")
                if grant_enabled is not None and not isinstance(grant_enabled, str):
                    client_inventory_complete = False
                    continue
                if isinstance(grant_enabled, str) and grant_enabled.casefold() == "true":
                    allowed_idps = attributes.get("oauth2.jwt.authorization.grant.idp")
                    if allowed_idps is None:
                        continue
                    if not isinstance(allowed_idps, str):
                        client_inventory_complete = False
                        continue
                    # Keycloak stores multi-valued client attributes as a
                    # single string separated by Constants.CFG_DELIMITER.
                    # Match whole aliases only; substring matches can turn an
                    # unrelated provider into positive vulnerability evidence.
                    if aliases.intersection(alias.strip() for alias in allowed_idps.split("##") if alias.strip()):
                        matched_client = True
            if not client_inventory_complete or matched_client or len(clients) < page_size:
                break
        else:
            client_inventory_complete = False

        if matched_client:
            jwt_grant_enabled = True
        elif not client_inventory_complete:
            jwt_inventory_complete = False

    observations: dict[str, Any] = {}

    def observe(condition: str, value: bool, source: str) -> None:
        observations[condition] = {
            "value": value,
            "source": source,
            "module": "keycloak",
            "host": str(ctx.host),
            "port": int(ctx.port),
            "scope": "selected_keycloak_instance",
        }

    if saml_configured or saml_inventory_complete:
        observe("keycloak.saml_broker_configured", saml_configured, "Keycloak Admin API identity-provider inventory")
    if disabled_saml_configured or disabled_saml_inventory_complete:
        observe(
            "keycloak.saml_identity_provider_disabled",
            disabled_saml_configured,
            "Keycloak Admin API identity-provider enabled state",
        )
    if jwt_grant_enabled or jwt_inventory_complete:
        observe(
            "keycloak.jwt_authorization_grant_enabled",
            jwt_grant_enabled,
            "Keycloak Admin API provider and confidential-client configuration",
        )
    return {"cve_condition_observations": observations} if observations else {}


def _json_keycloak_list(response: HttpResponse) -> list[Any] | None:
    if response.error or response.status != 200 or response.truncated:
        return None
    try:
        value = response.json()
    except (ValueError, UnicodeDecodeError):
        return None
    return value if isinstance(value, list) else None


__all__ = [
    "collect_airflow_cves",
    "collect_docker_cves",
    "collect_elastic_cves",
    "collect_grafana_cves",
    "collect_jenkins_cves",
    "collect_keycloak_cves",
    "collect_minio_cves",
    "collect_postgres_cves",
    "collect_redis_cves",
    "collect_vault_cves",
]
